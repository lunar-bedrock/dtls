// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ciphersuite

import (
	"bytes"
	"testing"

	"github.com/pion/dtls/v3/pkg/protocol"
	"github.com/pion/dtls/v3/pkg/protocol/recordlayer"
	"github.com/stretchr/testify/require"
)

// A record sealed in place in a buffer with spare room must match one sealed from an exact-size buffer.
func TestEncryptInPlaceMatchesCopy(t *testing.T) {
	key, iv := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{5}, 12)
	gcm, err := NewGCM(key[:16], iv[:4], key[:16], iv[:4])
	require.NoError(t, err)
	ccm, err := NewCCM(CCMTagLength, key[:16], iv[:4], key[:16], iv[:4])
	require.NoError(t, err)
	chacha, err := NewChaCha20Poly1305(key, iv, key, iv)
	require.NoError(t, err)
	suites := map[string]interface {
		Encrypt(*recordlayer.RecordLayer, []byte) ([]byte, error)
		Decrypt(recordlayer.Header, []byte) ([]byte, error)
	}{"gcm": gcm, "ccm": ccm, "chacha": chacha}

	for name, suite := range suites {
		for _, size := range []int{0, 1, 300, 1200} {
			hdr := recordlayer.Header{
				ContentType:    protocol.ContentTypeApplicationData,
				Version:        protocol.Version1_2,
				Epoch:          1,
				SequenceNumber: uint64(size) + 7, //nolint:gosec
				ContentLen:     uint16(size),     //nolint:gosec
			}
			headerRaw, err := hdr.Marshal()
			require.NoError(t, err)
			plain := bytes.Repeat([]byte{byte(size)}, size) //nolint:gosec
			record := append(headerRaw, plain...)           //nolint:gocritic

			exact := make([]byte, len(record))
			copy(exact, record)
			want, err := suite.Encrypt(&recordlayer.RecordLayer{Header: hdr}, exact)
			require.NoError(t, err)
			require.Equal(t, len(want), cap(want), "%s %d grew an exact-size buffer past the record", name, size)
			roomy := append(make([]byte, 0, len(record)+64), record...)
			got, err := suite.Encrypt(&recordlayer.RecordLayer{Header: hdr}, roomy)
			require.NoError(t, err)
			require.Equal(t, want, got, "%s %d", name, size)
			require.Same(t, &roomy[0], &got[0], "%s sealed in a new buffer", name)

			dec, err := suite.Decrypt(recordlayer.Header{}, got)
			require.NoError(t, err)
			require.Equal(t, plain, dec[recordlayer.FixedHeaderSize:], name)
		}
	}
}
