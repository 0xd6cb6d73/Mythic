package rabbitmq

import (
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	"github.com/its-a-feature/Mythic/database"
	"github.com/its-a-feature/Mythic/logging"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
)

// A cached payload whose enrollment can no longer be confirmed, here because
// the database is unreachable, is refused with an error instead of a panic.
func TestRefusedCachedPayloadMessageReturnsAnError(t *testing.T) {
	logging.Initialize()
	previous := database.DB
	db, err := sqlx.Open("postgres", "host=127.0.0.1 port=1 user=nobody dbname=nobody sslmode=disable connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	database.DB = db
	t.Cleanup(func() {
		database.DB = previous
		db.Close()
	})
	payloadUUID := uuid.NewString()
	cacheUUIDInfo("http", payloadUUID, &cachedUUIDInfo{UUID: payloadUUID, UUIDType: UUIDTYPEPAYLOAD, PayloadID: 1, OperationID: 1})
	t.Cleanup(func() { InvalidateCachedUUIDInfo(payloadUUID) })
	if info, err := LookupEncryptionData("http", payloadUUID, false); err == nil || info == nil || info.OperationID != 1 {
		t.Fatalf("lookup returned %v, %v", info, err)
	}
	message := []byte(base64.StdEncoding.EncodeToString(append([]byte(payloadUUID), "ciphertext"...)))
	response := recursiveProcessAgentMessage(&AgentMessageRawInput{Base64Message: &message, C2Profile: "http"})
	if response.Err == nil {
		t.Fatal("a message from a payload that could not be validated was accepted")
	}
}
