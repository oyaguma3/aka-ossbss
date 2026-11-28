package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oyaguma3/aka-ossbss/internal/kek"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

func TestResealTOTP(t *testing.T) {
	oldK, err := kek.Generate(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	newK, err := kek.Generate(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	secret := login.NewTOTPSecret()
	sealed, err := oldK.Seal(secret, login.TOTPAAD(7))
	if err != nil {
		t.Fatal(err)
	}
	out, err := resealTOTP(oldK, newK)(7, sealed)
	if err != nil {
		t.Fatal(err)
	}
	// 新しい KEK で、同じアカウントのものとしてだけ開ける。
	if got, err := newK.Open(out, login.TOTPAAD(7)); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("open with the new KEK: %v", err)
	}
	if _, err := oldK.Open(out, login.TOTPAAD(7)); err == nil {
		t.Error("the old KEK still opens the re-encrypted value")
	}
	if _, err := newK.Open(out, login.TOTPAAD(8)); err == nil {
		t.Error("another account's AAD opens the value")
	}
	// 今の KEK で開けない値（別の KEK のもの、別のアカウントの行のもの）は誤りにする。
	if _, err := resealTOTP(newK, oldK)(7, sealed); err == nil {
		t.Error("a value of another KEK was re-encrypted")
	}
	if _, err := resealTOTP(oldK, newK)(8, sealed); err == nil {
		t.Error("a value of another account was re-encrypted")
	}
}

func TestRotateKEKArgs(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if _, err := kek.GenerateFile(a); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	for _, args := range [][]string{nil, {"-old", a}, {"-new", a}, {"-old", a, "-new", b, "extra"}} {
		if err := rotateKEK(t.Context(), args, &out, &errOut); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", args, err)
		}
	}
	// ファイルがない・同じ KEK は、DB に触る前に断る。
	if err := rotateKEK(t.Context(), []string{"-old", a, "-new", b}, &out, &errOut); err == nil {
		t.Error("a missing file was accepted")
	}
	if err := rotateKEK(t.Context(), []string{"-old", a, "-new", a}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "same") {
		t.Errorf("the same KEK: %v", err)
	}
}
