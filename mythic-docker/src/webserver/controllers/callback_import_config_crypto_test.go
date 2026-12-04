package webcontroller

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestImportedCryptoValueChecksEveryField(t *testing.T) {
	var exported map[string]interface{}
	if err := json.Unmarshal([]byte(`{"value":"aes256_hmac","enc_key":"AAEC","dec_key":null}`), &exported); err != nil {
		t.Fatal(err)
	}
	value, encKey, decKey, err := importedCryptoValue(exported)
	if err != nil || value != "aes256_hmac" || encKey == nil || !bytes.Equal(*encKey, []byte{0, 1, 2}) || decKey != nil {
		t.Fatalf("exported parameter read as %q, %v, %v: %v", value, encKey, decKey, err)
	}
	for name, config := range map[string]string{
		"missing_value":      `{"enc_key":"AAEC","dec_key":"AAEC"}`,
		"numeric_value":      `{"value":1,"enc_key":"AAEC","dec_key":"AAEC"}`,
		"numeric_enc_key":    `{"value":"aes256_hmac","enc_key":1,"dec_key":"AAEC"}`,
		"object_dec_key":     `{"value":"aes256_hmac","enc_key":"AAEC","dec_key":{}}`,
		"enc_key_not_base64": `{"value":"aes256_hmac","enc_key":"%%%","dec_key":"AAEC"}`,
		"dec_key_not_base64": `{"value":"aes256_hmac","enc_key":"AAEC","dec_key":"%%%"}`,
	} {
		var v map[string]interface{}
		if err := json.Unmarshal([]byte(config), &v); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := importedCryptoValue(v); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
