package config

import (
	"strings"
	"testing"
	"time"
)

// answer runs ask with input as stdin and fails if it does not return.
func answer(t *testing.T, input string, ask func()) {
	t.Helper()
	previous := promptInput
	promptInput = strings.NewReader(input)
	t.Cleanup(func() { promptInput = previous })
	done := make(chan struct{})
	go func() {
		defer close(done)
		ask()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("prompt with input %q kept asking", input)
	}
}

func TestAskConfirmStopsWhenInputEnds(t *testing.T) {
	for input, want := range map[string]bool{
		"":             false,
		"maybe\n":      false,
		"maybe\nyes\n": true,
		"y":            true,
		"no\n":         false,
	} {
		var got bool
		answer(t, input, func() { got = AskConfirm("Continue?") })
		if got != want {
			t.Errorf("input %q answered %v", input, got)
		}
	}
}

func TestAskVariableLeavesTheVariableWhenInputEnds(t *testing.T) {
	answer(t, "", func() { AskVariable("Value", "PROMPT_TEST_VARIABLE") })
	if mythicEnv.IsSet("PROMPT_TEST_VARIABLE") {
		t.Fatal("a prompt without input set the variable")
	}
}
