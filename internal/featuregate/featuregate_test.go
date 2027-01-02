package featuregate

import (
	"strings"
	"testing"
)

func TestIsEnabled_DefaultDeny(t *testing.T) {
	resetOverride(t)
	if IsEnabled("test-gated-feature") {
		t.Error("an unlisted feature should be gated by default")
	}
}

func TestIsEnabled_OverrideEnablesEverything(t *testing.T) {
	resetOverride(t)
	EnableOverride()
	for _, f := range []Feature{"test-gated-feature", FeatureNPMRCAudit, FeaturePipConfigAudit, FeaturePnpmConfigAudit, FeatureBunConfigAudit, FeatureYarnConfigAudit} {
		if !IsEnabled(f) {
			t.Errorf("%s should be enabled when override is set", f)
		}
	}
}

func TestUnavailableMessage(t *testing.T) {
	msg := UnavailableMessage("test-command")
	if !strings.Contains(msg, "test-command") {
		t.Errorf("message %q should name the command", msg)
	}
	if !strings.Contains(msg, "beta") {
		t.Errorf("message %q should mention beta", msg)
	}
}

func resetOverride(t *testing.T) {
	t.Helper()
	prev := override
	t.Cleanup(func() { override = prev })
	override = false
}
