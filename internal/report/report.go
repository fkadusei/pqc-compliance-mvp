package report

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"

	"github.com/example/pqcscan/internal/model"
)

func JSON(path string, report model.Report) error {
	if report.Findings == nil {
		report.Findings = []model.Finding{}
	}
	if report.CBOM == nil {
		report.CBOM = []model.Component{}
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err = ValidateJSON(body); err != nil {
		return err
	}
	return writeAtomic(path, func(writer io.Writer) error {
		_, err := writer.Write(append(body, '\n'))
		return err
	})
}

//go:embed report.html
var pageSource string

var page = template.Must(template.New("report").Funcs(template.FuncMap{"groups": groups, "statusLabel": statusLabel, "nextAction": nextAction, "counts": counts, "findingStatus": findingStatus, "requirementText": requirementText, "ruleRequirementText": ruleRequirementText, "decisionReason": decisionReason, "outcomeClass": outcomeClass}).Parse(pageSource))

func HTML(path string, report model.Report) error {
	hasAssessment := report.Assessment != nil
	for _, f := range report.Findings {
		hasAssessment = hasAssessment || f.Assessment != nil
	}
	if report.SchemaVersion == "1.5.0" || hasAssessment {
		body, err := json.Marshal(report)
		if err != nil {
			return err
		}
		if err := ValidateJSON(body); err != nil {
			return err
		}
	}
	return writeAtomic(path, func(writer io.Writer) error { return page.Execute(writer, reportView{Report: report}) })
}

func EnsureDir(path string) error {
	clean := filepath.Clean(path)
	if info, err := os.Lstat(clean); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("output directory must not be a symbolic link")
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return err
	}
	return os.Chmod(clean, 0o700)
}

func RefuseExisting(paths ...string) error {
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("report output already exists: %s; choose a new --output directory or use --overwrite", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func writeAtomic(path string, write func(io.Writer) error) (err error) {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".pqcscan-report-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { temporary.Close(); os.Remove(temporaryPath) }()
	if err = temporary.Chmod(0o600); err != nil {
		return err
	}
	if err = write(temporary); err != nil {
		return err
	}
	if err = temporary.Sync(); err != nil {
		return err
	}
	if err = temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
