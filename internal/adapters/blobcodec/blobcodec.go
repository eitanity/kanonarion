// Package blobcodec provides transparent zstd compression for SQLite BLOB columns.
//
// Encode compresses with zstd at maximum compression (writes are write-once per
// module extraction, so throughput matters less than ratio). Decode auto-detects
// compressed vs uncompressed data by checking the zstd magic number, so rows
// written before compression was introduced continue to read correctly.
package blobcodec

import (
	"fmt"

	"github.com/klauspost/compress/zstd"
)

// zstd frame magic number (little-endian 0xFD2FB528).
var zstdMagic = [4]byte{0x28, 0xb5, 0x2f, 0xfd}

var (
	enc = newEncoder()
	dec = newDecoder()
)

// newEncoder uses one worker, not the default one per core: each holds a
// ~103 MB best-compression window, and EncodeAll only ever uses the first. The
// default reservation exhausts a many-core host under -race.
func newEncoder() *zstd.Encoder {
	e, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		panic("blobcodec: init encoder: " + err.Error())
	}
	return e
}

// newDecoder keeps the default width: ~1 MB per worker, and reads are
// genuinely concurrent.
func newDecoder() *zstd.Decoder {
	d, err := zstd.NewReader(nil)
	if err != nil {
		panic("blobcodec: init decoder: " + err.Error())
	}
	return d
}

// Encode compresses data with zstd. Safe for concurrent use.
func Encode(data []byte) []byte {
	return enc.EncodeAll(data, make([]byte, 0, len(data)/4))
}

// Decode returns decompressed data if data is zstd-compressed, or data unchanged
// if it is raw (backward-compatibility path for rows written before).
// Safe for concurrent use.
func Decode(data []byte) ([]byte, error) {
	if len(data) < 4 || [4]byte(data[:4]) != zstdMagic {
		return data, nil
	}
	out, err := dec.DecodeAll(data, make([]byte, 0, len(data)*4))
	if err != nil {
		return nil, fmt.Errorf("decompressing blob: %w", err)
	}
	return out, nil
}
