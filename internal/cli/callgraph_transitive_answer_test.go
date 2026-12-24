package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	cgapp "code.eitanity.com/kanonarion/internal/callgraph/application"
	cgdomain "code.eitanity.com/kanonarion/internal/callgraph/domain"
	cgports "code.eitanity.com/kanonarion/internal/callgraph/ports"
	"code.eitanity.com/kanonarion/internal/cli/testfakes"
)

// transitiveAnswerCase is one transitive query whose --json answer must equal
// the answer line its text form prints.
type transitiveAnswerCase struct {
	name      string
	callers   bool
	symbol    string
	opts      cgports.EdgeQueryOptions
	fake      func() *testfakes.FakeQueryCallGraph
	want      cgdomain.AnswerOutcome
	textShown bool   // whether the text path prints an answer line
	reason    string // the reason a line-less text answer leaves to JSON alone
}

func transitiveAnswerCases() []transitiveAnswerCase {
	dispatchRec := func() *testfakes.FakeQueryCallGraph {
		return fakeWithRecord("example.com/m", "v1.0.0", cgapp.PipelineVersion, builtRecord(
			[]cgdomain.CallNode{
				{ID: "example.com/m.(*Target).Do", Symbol: "Do"},
				{ID: "example.com/m.(*OtherImpl).Do", Symbol: "Do"},
			},
			[]cgdomain.CallEdge{{FromID: "example.com/m.Client", ToID: "example.com/m.(*OtherImpl).Do", Confidence: cgdomain.ConfidenceUnknown}},
		))
	}
	leaf := func() *testfakes.FakeQueryCallGraph {
		return fakeWithRecord("example.com/m", "v1.0.0", cgapp.PipelineVersion,
			builtRecord([]cgdomain.CallNode{{ID: "example.com/m.Leaf", Symbol: "Leaf"}}, nil))
	}
	typeOnly := func() *testfakes.FakeQueryCallGraph {
		return fakeWithRecord("example.com/m", "v1.0.0", cgapp.PipelineVersion, cgdomain.CallGraphRecord{
			Completeness: cgdomain.CompletenessTypeOnly,
			Nodes:        []cgdomain.CallNode{{ID: "example.com/m.Leaf", Symbol: "Leaf"}},
		})
	}
	presentCallers := func() *testfakes.FakeQueryCallGraph {
		uc := testfakes.NewFakeQueryCallGraph()
		uc.SetTraverseCallers([]cgports.CallEdgeRef{
			{FromID: "example.com/app.Main", ToID: "fmt.Println", ModulePath: "example.com/app", ModuleVersion: "v1.0.0"},
		}, []string{"example.com/app.Main"})
		return uc
	}
	presentCallees := func() *testfakes.FakeQueryCallGraph {
		uc := testfakes.NewFakeQueryCallGraph()
		uc.SetTraverseCallees([]cgports.CallEdgeRef{
			{FromID: "example.com/app.Main", ToID: "example.com/app.Helper", ModulePath: "example.com/app", ModuleVersion: "v1.0.0"},
			{FromID: "example.com/app.Helper", ToID: "fmt.Println", ModulePath: "example.com/app", ModuleVersion: "v1.0.0"},
		}, []string{"example.com/app.Helper", "fmt.Println"})
		return uc
	}
	presentDispatch := func() *testfakes.FakeQueryCallGraph {
		uc := dispatchFake()
		uc.SetTraverseCallers([]cgports.CallEdgeRef{callerRef(dispatchedMethod, plainMethod)}, []string{dispatchedMethod})
		return uc
	}
	excl := cgports.EdgeQueryOptions{ExcludeTests: true}
	return []transitiveAnswerCase{
		{name: "callers unresolved", callers: true, symbol: "example.com/m.(*Target).Do", fake: dispatchRec, want: cgdomain.AnswerUnresolved, textShown: true},
		{name: "callers absent", callers: true, symbol: plainMethod, fake: dispatchFake, want: cgdomain.AnswerResolvedAbsent, textShown: true},
		{name: "callers absent, production only", callers: true, symbol: plainMethod, opts: excl, fake: dispatchFake, want: cgdomain.AnswerResolvedAbsent, textShown: true},
		{name: "callers present, qualified", callers: true, symbol: plainMethod, fake: presentDispatch, want: cgdomain.AnswerResolvedPresent, textShown: true},
		{name: "callers present, unqualified", callers: true, symbol: "fmt.Println", fake: presentCallers, want: cgdomain.AnswerResolvedPresent,
			reason: "1 transitive caller of fmt.Println"},
		{name: "callees unresolved", symbol: "example.com/m.Leaf", fake: typeOnly, want: cgdomain.AnswerUnresolved, textShown: true},
		{name: "callees absent", symbol: "example.com/m.Leaf", fake: leaf, want: cgdomain.AnswerResolvedAbsent, textShown: true},
		{name: "callees absent, production only", symbol: "example.com/m.Leaf", opts: excl, fake: leaf, want: cgdomain.AnswerResolvedAbsent, textShown: true},
		{name: "callees present, unqualified", symbol: "example.com/app.Main", fake: presentCallees, want: cgdomain.AnswerResolvedPresent,
			reason: "2 transitive callees of example.com/app.Main"},
	}
}

func runTransitiveForAnswer(t *testing.T, tc transitiveAnswerCase, jsonOut bool) string {
	t.Helper()
	run := runCalleesTransitive
	if tc.callers {
		run = runCallersTransitive
	}
	storeDispatchNotice.reset()
	defer storeDispatchNotice.reset()
	var buf bytes.Buffer
	if err := run(context.Background(), tc.symbol, 1, jsonOut, tc.fake(), &buf, buildScope{}, tc.opts, nil); err != nil {
		t.Fatalf("run (json=%v): %v", jsonOut, err)
	}
	return buf.String()
}

// The --transitive --json document states the answer the text path prints for
// the same query, in every state, with both keys present on every document.
func TestTransitiveJSON_AnswerIsTheTextAnswer(t *testing.T) {
	for _, tc := range transitiveAnswerCases() {
		t.Run(tc.name, func(t *testing.T) {
			wantReason := textAnswerReason(t, tc, runTransitiveForAnswer(t, tc, false))
			got := decodeTransitiveAnswer(t, runTransitiveForAnswer(t, tc, true))
			if got.Answer != string(tc.want) || got.AnswerReason != wantReason {
				t.Errorf("json answer = %q / %q, want %q / %q", got.Answer, got.AnswerReason, tc.want, wantReason)
			}
			if tc.opts.ExcludeTests && tc.want == cgdomain.AnswerResolvedAbsent &&
				!strings.Contains(got.AnswerReason, "production only; --exclude-tests was given") {
				t.Errorf("a narrowed answer's reason must say so, got %q", got.AnswerReason)
			}
		})
	}
}

// textAnswerReason checks the text answer line against the case and returns its
// reason: the text after the dash, or the case's reason when no line is shown.
func textAnswerReason(t *testing.T, tc transitiveAnswerCase, text string) string {
	t.Helper()
	var line string
	for l := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(l, "answer: ") {
			line = l
		}
	}
	if tc.textShown != (line != "") {
		t.Fatalf("text answer line shown = %v, want %v:\n%s", line != "", tc.textShown, text)
	}
	if line == "" {
		return tc.reason
	}
	state, reason, ok := strings.Cut(strings.TrimPrefix(line, "answer: "), " — ")
	if !ok || state != string(tc.want) {
		t.Fatalf("text answer %q, want state %s", line, tc.want)
	}
	return reason
}

// decodeTransitiveAnswer decodes the document, failing when either answer key
// is absent.
func decodeTransitiveAnswer(t *testing.T, doc string) transitiveResult {
	t.Helper()
	var keys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &keys); err != nil {
		t.Fatalf("decoding %q: %v", doc, err)
	}
	for _, k := range []string{"answer", "answer_reason"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("key %q absent from %s", k, doc)
		}
	}
	var got transitiveResult
	if err := json.Unmarshal([]byte(doc), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	return got
}
