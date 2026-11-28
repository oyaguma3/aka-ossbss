package login

import "testing"

// BenchmarkHashDefault は、出発点の値（64 MiB・3 回・並列 4）での 1 回の計算の時間を測る（VPS で値を合わせるときの目安）。
func BenchmarkHashDefault(b *testing.B) {
	h, err := NewHasher(DefaultParams)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := h.Hash(b.Context(), "correct horse battery staple"); err != nil {
			b.Fatal(err)
		}
	}
}
