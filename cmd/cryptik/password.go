package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

// One buffered reader per stdin, so several passwords can come one per
// line (a new reader per prompt could swallow the next line).
var (
	stdinFile   *os.File
	stdinReader *bufio.Reader
)

func stdin() *bufio.Reader {
	if stdinFile != os.Stdin {
		stdinFile, stdinReader = os.Stdin, bufio.NewReader(os.Stdin)
	}
	return stdinReader
}

// readNewPassword asks for a new password twice.
func readNewPassword(prompt string) ([]byte, error) {
	pw, err := readPassword(prompt)
	if err != nil {
		return nil, err
	}
	again, err := readPassword("Repeat it: ")
	if err != nil {
		clear(pw)
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(pw, again) {
		clear(pw)
		return nil, errors.New("the passwords don't match")
	}
	return pw, nil
}

// readPassword prompts on the terminal without echo, or reads one line from
// stdin when it is not a terminal (for scripts and tests).
func readPassword(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		pw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		return pw, nil
	}
	line, err := stdin().ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, errors.New("no password on stdin")
	}
	return bytes.TrimRight(line, "\r\n"), nil
}
