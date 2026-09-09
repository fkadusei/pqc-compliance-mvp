package main

import (
	"debug/elf"
	"debug/pe"
	"errors"
	"fmt"
	"os"
	"sort"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go-symbol-list <binary>")
		os.Exit(2)
	}
	names, err := symbolNames(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: binary symbol table unavailable")
		os.Exit(1)
	}
	for _, name := range names {
		fmt.Println(name)
	}
}

func symbolNames(path string) ([]string, error) {
	if file, err := elf.Open(path); err == nil {
		defer file.Close()
		symbols, symbolErr := file.Symbols()
		if symbolErr != nil {
			return nil, symbolErr
		}
		names := make([]string, 0, len(symbols))
		for _, symbol := range symbols {
			names = append(names, symbol.Name)
		}
		return normalizeNames(names)
	}
	if file, err := pe.Open(path); err == nil {
		defer file.Close()
		names := make([]string, 0, len(file.Symbols))
		for _, symbol := range file.Symbols {
			if symbol != nil {
				names = append(names, symbol.Name)
			}
		}
		return normalizeNames(names)
	}
	return nil, errors.New("unsupported executable format")
}

func normalizeNames(names []string) ([]string, error) {
	sort.Strings(names)
	output := names[:0]
	for _, name := range names {
		if name == "" || len(output) > 0 && output[len(output)-1] == name {
			continue
		}
		output = append(output, name)
	}
	if len(output) == 0 {
		return nil, errors.New("empty symbol table")
	}
	return output, nil
}
