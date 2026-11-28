package login

import (
	"encoding/base64"
	"fmt"

	"rsc.io/qr"
)

// QRDataURI は、text の QR コードを PNG にして data: の URI で返す（画面に埋め込む。外のサービスを使わない。設計概要 §5.3）。
func QRDataURI(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", fmt.Errorf("login: qr code: %w", err)
	}
	// 1 つの点を 5 ピクセルにする（認証アプリの URI は 49〜57 個の点なので、およそ 280 ピクセル四方）。
	code.Scale = 5
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()), nil
}
