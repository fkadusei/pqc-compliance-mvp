//go:build cgo && darwin

package detector

/*
#cgo CFLAGS: -I/opt/homebrew/opt/tree-sitter/include -I/opt/homebrew/opt/tree-sitter-python/include
#cgo LDFLAGS: /opt/homebrew/opt/tree-sitter/lib/libtree-sitter.dylib /opt/homebrew/opt/tree-sitter-python/lib/libtree-sitter-python.dylib
#include <stdlib.h>
#include <string.h>
#include <tree_sitter/api.h>
#include <tree_sitter/tree-sitter-python.h>

static void pqc_blank_node(char *output, TSNode node, uint32_t length) {
  uint32_t start = ts_node_start_byte(node);
  uint32_t end = ts_node_end_byte(node);
  if (start > length) return;
  if (end > length) end = length;
  for (uint32_t i = start; i < end; i++) {
    if (output[i] != '\n' && output[i] != '\r') output[i] = ' ';
  }
}

static void pqc_filter_nodes(char *output, TSNode node, uint32_t length) {
  const char *type = ts_node_type(node);
  if (strcmp(type, "comment") == 0) {
    pqc_blank_node(output, node, length);
    return;
  }
  if (strcmp(type, "expression_statement") == 0 && ts_node_child_count(node) == 1) {
    TSNode child = ts_node_child(node, 0);
    if (strcmp(ts_node_type(child), "string") == 0) {
      pqc_blank_node(output, node, length);
      return;
    }
  }
  uint32_t count = ts_node_child_count(node);
  for (uint32_t i = 0; i < count; i++) pqc_filter_nodes(output, ts_node_child(node, i), length);
}

static int pqc_sanitize_python(const char *source, uint32_t length, char *output) {
  TSParser *parser = ts_parser_new();
  if (!parser) return 0;
  if (!ts_parser_set_language(parser, tree_sitter_python())) { ts_parser_delete(parser); return 0; }
  TSTree *tree = ts_parser_parse_string(parser, NULL, source, length);
  if (!tree) { ts_parser_delete(parser); return 0; }
  TSNode root = ts_tree_root_node(tree);
  if (ts_node_has_error(root)) { ts_tree_delete(tree); ts_parser_delete(parser); return 0; }
  memcpy(output, source, length);
  pqc_filter_nodes(output, root, length);
  ts_tree_delete(tree);
  ts_parser_delete(parser);
  return 1;
}

static void pqc_collect_call_nodes(TSNode node, uint32_t *starts, uint32_t *ends, uint32_t *rows, uint32_t max, uint32_t *count) {
  if (*count >= max) return;
  if (strcmp(ts_node_type(node), "call") == 0) {
    TSPoint point = ts_node_start_point(node);
    starts[*count] = ts_node_start_byte(node);
    ends[*count] = ts_node_end_byte(node);
    rows[*count] = point.row;
    (*count)++;
  }
  uint32_t children = ts_node_child_count(node);
  for (uint32_t i = 0; i < children && *count < max; i++) pqc_collect_call_nodes(ts_node_child(node, i), starts, ends, rows, max, count);
}

static uint32_t pqc_python_call_spans(const char *source, uint32_t length, uint32_t *starts, uint32_t *ends, uint32_t *rows, uint32_t max) {
  TSParser *parser = ts_parser_new();
  if (!parser) return 0;
  if (!ts_parser_set_language(parser, tree_sitter_python())) { ts_parser_delete(parser); return 0; }
  TSTree *tree = ts_parser_parse_string(parser, NULL, source, length);
  if (!tree) { ts_parser_delete(parser); return 0; }
  TSNode root = ts_tree_root_node(tree);
  if (ts_node_has_error(root)) { ts_tree_delete(tree); ts_parser_delete(parser); return 0; }
  uint32_t count = 0;
  pqc_collect_call_nodes(root, starts, ends, rows, max, &count);
  ts_tree_delete(tree);
  ts_parser_delete(parser);
  return count;
}
*/
import "C"
import (
	"strings"
	"unsafe"
)

func sanitizePython(source []byte) ([]byte, bool) {
	if len(source) == 0 {
		return nil, false
	}
	out := make([]byte, len(source))
	ok := C.pqc_sanitize_python((*C.char)(unsafe.Pointer(&source[0])), C.uint32_t(len(source)), (*C.char)(unsafe.Pointer(&out[0])))
	return out, ok == 1
}

func extractPythonCallFacts(source, sanitized []byte, aliases map[string]string) map[int][]string {
	facts := map[int][]string{}
	if len(source) == 0 || len(sanitized) != len(source) {
		return facts
	}
	const max = 512
	starts := make([]C.uint32_t, max)
	ends := make([]C.uint32_t, max)
	rows := make([]C.uint32_t, max)
	count := C.pqc_python_call_spans((*C.char)(unsafe.Pointer(&source[0])), C.uint32_t(len(source)), &starts[0], &ends[0], &rows[0], max)
	for i := 0; i < int(count); i++ {
		start, end := int(starts[i]), int(ends[i])
		if start < 0 || end > len(sanitized) || start >= end {
			continue
		}
		fact := strings.Join(strings.Fields(string(sanitized[start:end])), " ")
		canonical := canonicalFacts(fact, aliases)
		if len(canonical) > 0 {
			fact = canonical[0]
		}
		line := int(rows[i]) + 1
		facts[line] = appendUnique(facts[line], fact)
	}
	return facts
}
