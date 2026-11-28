package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/oyaguma3/aka-ossbss/internal/kek"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// rotateKEK は、利用者の確認コード（TOTP）の秘密の値を、新しい KEK で暗号化し直す（設計概要 §5.9。SD5）。
//
// 手順: aka-ossbss を止める → rotate-kek -old 今の KEK -new 新しい KEK → KEK のファイルを新しいものに置き換える → 起動する。
// 1 つのトランザクションで行い、1 つでも失敗したら何も変えない。一括投入の待ちのファイルは暗号化し直さないので、
// 確定待ち・待ち・実行中のジョブがあれば断る（先に終えるか、取り消す）。
func rotateKEK(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rotate-kek", flag.ContinueOnError)
	fs.SetOutput(stderr)
	oldPath := fs.String("old", "", "今の KEK のファイル")
	newPath := fs.String("new", "", "新しい KEK のファイル（aka-ossbss gen-kek -out で作る）")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *oldPath == "" || *newPath == "" || fs.NArg() > 0 {
		return errors.New("usage: aka-ossbss rotate-kek -old <今の KEK のファイル> -new <新しい KEK のファイル>")
	}
	oldK, err := kek.Load(*oldPath)
	if err != nil {
		return err
	}
	newK, err := kek.Load(*newPath)
	if err != nil {
		return err
	}
	if oldK.ID() == newK.ID() {
		return errors.New("the old and the new KEK are the same")
	}
	_, _, d, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer d.Close()
	if n, err := d.CountOpenJobs(ctx); err != nil {
		return err
	} else if n > 0 {
		return fmt.Errorf("%d bulk job(s) still hold a file encrypted with the old KEK (waiting for confirmation, queued or running). "+
			"Finish or cancel them first", n)
	}
	n, err := d.RotateTOTP(ctx, newK.ID(), resealTOTP(oldK, newK))
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "re-encrypted %d TOTP secret(s): kek %s -> %s\n", n, oldK.ID(), newK.ID())
	fmt.Fprintf(stderr, "replace the KEK file with the new one before starting aka-ossbss\n")
	return nil
}

// resealTOTP は、確認コードの秘密の値を oldK で開き、newK で暗号化し直す関数を返す。
func resealTOTP(oldK, newK *kek.KEK) func(accountID int64, sealed []byte) ([]byte, error) {
	return func(accountID int64, sealed []byte) ([]byte, error) {
		aad := login.TOTPAAD(accountID)
		plain, err := oldK.Open(sealed, aad)
		if err != nil {
			return nil, fmt.Errorf("cannot decrypt with the old KEK %s: %w", oldK.ID(), err)
		}
		return newK.Seal(plain, aad)
	}
}
