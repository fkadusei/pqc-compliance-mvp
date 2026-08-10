package detector

import "strings"

type lineCommentAnalyzer struct {
	lines    []string
	detector string
}

func newLineCommentAnalyzer(extension string, source []byte) (Analyzer, bool) {
	if len(source) == 0 {
		return nil, false
	}
	markers := []byte{'#'}
	if extension == ".ini" || extension == ".conf" || extension == ".cnf" {
		markers = append(markers, ';')
	}
	if extension == ".properties" {
		markers = append(markers, '!')
	}
	lines := strings.Split(string(source), "\n")
	for i, line := range lines {
		lines[i] = stripLineComment(line, markers)
	}
	return &lineCommentAnalyzer{lines: lines, detector: "config-lexical-v1"}, true
}

func (a *lineCommentAnalyzer) Analyze(number int, raw string) Line {
	searchable := raw
	if number > 0 && number <= len(a.lines) {
		searchable = a.lines[number-1]
	}
	kind := "text"
	if strings.TrimSpace(searchable) == "" {
		searchable = ""
		kind = "comment"
	}
	return Line{Number: number, Raw: raw, Searchable: searchable, Kind: kind, Confidence: "MEDIUM", Detector: a.detector}
}

func stripLineComment(line string, markers []byte) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		b := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
			} else if b == quote {
				quote = 0
			}
			continue
		}
		if b == '\'' || b == '"' {
			quote = b
			continue
		}
		for _, marker := range markers {
			if b == marker {
				return line[:i]
			}
		}
	}
	return line
}
