package rabbitmq

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/its-a-feature/Mythic/database"
	databaseStructs "github.com/its-a-feature/Mythic/database/structs"
	"github.com/jmoiron/sqlx"
)

const (
	edgeTestOperationID = 7
	edgeTestParentID    = 1
	edgeTestChildID     = 2
	edgeTestParentUUID  = "parent-callback-uuid"
	edgeTestChildUUID   = "child-callback-uuid"
	edgeTestC2Profile   = "tcp"
)

// Set MYTHIC_P2P_EDGE_TEST_DATABASE_URL to an expendable PostgreSQL database.
// Each run uses a private schema; no RabbitMQ service or running Mythic is needed.
func setupP2PEdgeTest(t *testing.T) *sqlx.DB {
	t.Helper()
	dsn := os.Getenv("MYTHIC_P2P_EDGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set MYTHIC_P2P_EDGE_TEST_DATABASE_URL to run PostgreSQL P2P edge regressions")
	}
	admin, err := sqlx.Connect("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("p2p_edge_test_%d", time.Now().UnixNano())
	admin.MustExec(`CREATE SCHEMA ` + schema)
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	db, err := sqlx.Connect("postgres", parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	previousDB := database.DB
	database.DB = db
	previousGraph := callbackGraph.adjMatrix
	previousC2Profiles := c2profileNameToIdMap
	callbackGraph.lock.Lock()
	callbackGraph.adjMatrix = make(map[int][]cbGraphAdjMatrixEntry)
	callbackGraph.lock.Unlock()
	c2profileNameToIdMapLock.Lock()
	c2profileNameToIdMap = map[string]databaseStructs.C2profile{
		edgeTestC2Profile: {ID: 1, Name: edgeTestC2Profile, IsP2p: true},
	}
	c2profileNameToIdMapLock.Unlock()
	t.Cleanup(func() {
		database.DB = previousDB
		callbackGraph.lock.Lock()
		callbackGraph.adjMatrix = previousGraph
		callbackGraph.lock.Unlock()
		c2profileNameToIdMapLock.Lock()
		c2profileNameToIdMap = previousC2Profiles
		c2profileNameToIdMapLock.Unlock()
		BFSCache.Reset()
		callbackCheckinTargets.Reset()
		db.Close()
		admin.MustExec(`DROP SCHEMA ` + schema + ` CASCADE`)
		admin.Close()
	})
	db.MustExec(`CREATE TABLE callback (
            id integer PRIMARY KEY, operation_id integer NOT NULL, agent_callback_id text NOT NULL,
            last_checkin timestamp NOT NULL DEFAULT now());
        CREATE TABLE callbackgraphedge (
            id serial PRIMARY KEY, operation_id integer NOT NULL, source_id integer NOT NULL,
            destination_id integer NOT NULL, c2_profile_id integer NOT NULL, apitokens_id integer,
            start_timestamp timestamp NOT NULL DEFAULT now(), end_timestamp timestamp)`)
	db.MustExec(`INSERT INTO callback (id, operation_id, agent_callback_id) VALUES ($1, $2, $3), ($4, $2, $5)`,
		edgeTestParentID, edgeTestOperationID, edgeTestParentUUID, edgeTestChildID, edgeTestChildUUID)
	// The parent linked the child earlier: one active edge, in the database and the graph.
	callbackGraph.AddByAgentIds(edgeTestParentUUID, edgeTestChildUUID, edgeTestC2Profile, edgeTestOperationID)
	if active := activeP2PEdges(t, db); active != 1 || !graphRoutesToChild() {
		t.Fatalf("setup: expected one active edge the graph routes, got %d active, routed=%v", active, graphRoutesToChild())
	}
	return db
}

func activeP2PEdges(t *testing.T, db *sqlx.DB) int {
	t.Helper()
	var count int
	if err := db.Get(&count, `SELECT count(*) FROM callbackgraphedge
		WHERE source_id=$1 AND destination_id=$2 AND end_timestamp IS NULL`, edgeTestParentID, edgeTestChildID); err != nil {
		t.Fatal(err)
	}
	return count
}

func graphRoutesToChild() bool {
	return len(callbackGraph.GetBFSPath(edgeTestParentID, edgeTestChildID)) > 0
}

// parentMessageClosingChildConnection applies the edge announcement a parent
// sends when it closes its connection to the child.
func parentMessageClosingChildConnection() map[p2pConnection]bool {
	return applyAgentMessageEdges(&cachedUUIDInfo{
		UUID: edgeTestParentUUID, UUIDType: UUIDTYPECALLBACK, CallbackID: edgeTestParentID, OperationID: edgeTestOperationID,
	}, []agentMessagePostResponseEdges{{
		Source: edgeTestParentUUID, Destination: edgeTestChildUUID, Action: "remove", C2Profile: edgeTestC2Profile,
	}})
}

// A parent linked to a child that is still connected replaces its connection:
// one message reports the old connection's edge removed and carries the
// child's first message on the new connection, under a UUID the parent made up
// for it. The child must keep a route.
func TestReplacedP2PConnectionKeepsAnEdge(t *testing.T) {
	db := setupP2PEdgeTest(t)

	closed := parentMessageClosingChildConnection()
	if active := activeP2PEdges(t, db); active != 0 {
		t.Fatalf("the removal was not applied before the delegates: %d active edges", active)
	}
	newConnection := delegateMessage{SuppliedUuid: "new-connection-uuid", C2ProfileName: edgeTestC2Profile}
	if !addImplicitP2PEdge(closed, edgeTestParentUUID, newConnection, edgeTestChildUUID, edgeTestOperationID) {
		t.Fatal("a delegate from the new connection did not add an edge")
	}

	deadline := time.Now().Add(3 * time.Second)
	for activeP2PEdges(t, db) != 1 || !graphRoutesToChild() {
		if time.Now().After(deadline) {
			t.Fatalf("child left without a route: %d active edges, routed=%v", activeP2PEdges(t, db), graphRoutesToChild())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A child sends a last message and its connection closes before the parent's
// next message, which carries both. The edge must end.
func TestDelegateFromClosedP2PConnectionLeavesEdgeEnded(t *testing.T) {
	db := setupP2PEdgeTest(t)

	closed := parentMessageClosingChildConnection()
	sameConnection := delegateMessage{SuppliedUuid: edgeTestChildUUID, C2ProfileName: edgeTestC2Profile}
	if addImplicitP2PEdge(closed, edgeTestParentUUID, sameConnection, edgeTestChildUUID, edgeTestOperationID) {
		// Let the add finish while its tables still exist.
		deadline := time.Now().Add(3 * time.Second)
		for activeP2PEdges(t, db) == 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("a delegate read before its connection closed added the edge back")
	}
	if active := activeP2PEdges(t, db); active != 0 || graphRoutesToChild() {
		t.Fatalf("closed connection still routed: %d active edges, routed=%v", active, graphRoutesToChild())
	}
}
