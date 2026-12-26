package config

import (
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestShouldFailRespectsFailOnSeverity(t *testing.T) {
	warnFinding := []model.Finding{{Status: model.StatusWarn, Severity: model.SevWarn}}
	highFinding := []model.Finding{{Status: model.StatusFail, Severity: model.SevHigh}}
	critFinding := []model.Finding{{Status: model.StatusFail, Severity: model.SevCritical}}
	passFinding := []model.Finding{{Status: model.StatusPass, Severity: model.SevInfo}}

	cfgHigh := Default()
	if cfgHigh.ShouldFail(warnFinding, false) {
		t.Errorf("default high threshold should not fail on warn")
	}
	if !cfgHigh.ShouldFail(highFinding, false) || !cfgHigh.ShouldFail(critFinding, false) {
		t.Errorf("default high threshold should fail on high and critical")
	}

	cfgCrit := Default()
	cfgCrit.Policy.FailOnSeverity = model.SevCritical
	if cfgCrit.ShouldFail(highFinding, false) {
		t.Errorf("critical threshold should not fail on high")
	}
	if !cfgCrit.ShouldFail(critFinding, false) {
		t.Errorf("critical threshold should fail on critical")
	}
	if !cfgCrit.ShouldFail(warnFinding, true) {
		t.Errorf("--strict should fail on warn even when fail_on_severity is critical")
	}

	cfgInfo := Default()
	cfgInfo.Policy.FailOnSeverity = model.SevInfo
	if cfgInfo.ShouldFail(passFinding, false) {
		t.Errorf("info threshold must never fail on pass findings")
	}
	if !cfgInfo.ShouldFail(warnFinding, false) {
		t.Errorf("info threshold should fail on warn findings")
	}
}