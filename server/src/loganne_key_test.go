package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

type sentEvent struct{ authorization, body string }

// loganneTestDatastore returns a datastore which sends real events to a stub
// Loganne, along with what that received and what was logged
func loganneTestDatastore(test *testing.T, environment string) (Datastore, *[]sentEvent, *bytes.Buffer) {
	events := &[]sentEvent{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*events = append(*events, sentEvent{r.Header.Get("Authorization"), string(body)})
		w.WriteHeader(http.StatusAccepted)
	}))
	test.Cleanup(server.Close)
	test.Setenv("SYSTEM", "lucos_creds")
	test.Setenv("LOGANNE_ENDPOINT", server.URL)
	logs := &bytes.Buffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	test.Cleanup(func() { slog.SetDefault(previous) })

	dir := test.TempDir()
	datastore := initDatastore(filepath.Join(dir, "creds.sqlite"), filepath.Join(dir, "data_key"), nil, nil)
	datastore.loganne = newLoganne(datastore, environment, "https://creds.example")
	return datastore, events, logs
}

func storedValue(test *testing.T, datastore Datastore, system string, environment string, key string) string {
	credentials, err := datastore.getAllCredentialsBySystemEnvironment(system, environment)
	assertNoError(test, err)
	if credentials[key] == "" {
		test.Fatalf("no %s stored for %s", key, system)
	}
	return credentials[key]
}

func link(test *testing.T, datastore Datastore) (key string) {
	assertNoError(test, datastore.updateLinkedCredential("lucos_creds", "production", "lucos_loganne", "production", "loganne:write"))
	return storedValue(test, datastore, "lucos_creds", "production", "KEY_LUCOS_LOGANNE")
}

func TestLoganneKeyFollowsTheLink(test *testing.T) {
	datastore, events, logs := loganneTestDatastore(test, "production")

	assertNoError(test, datastore.updateCredential("lucos_test", "production", "SECRET", "a-secret-value"))
	assertEqual(test, "Events sent without a link", 0, len(*events))
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "no link to lucos_loganne") {
		test.Errorf("missing link not logged as an error: %s", logs)
	}

	first := link(test, datastore)
	assertEqual(test, "Events sent on creating the link", 2, len(*events))
	assertEqual(test, "Wrong key", "Bearer "+first, (*events)[1].authorization)

	second := link(test, datastore)
	assertNoError(test, datastore.updateCredential("lucos_test", "production", "SECRET", "a-secret-value"))
	assertEqual(test, "Replaced key not used", "Bearer "+second, (*events)[len(*events)-1].authorization)

	sent := len(*events)
	assertNoError(test, datastore.deleteLinkedCredential("lucos_creds", "production", "lucos_loganne"))
	assertNoError(test, datastore.deleteCredential("lucos_test", "production", "SECRET"))
	assertEqual(test, "Events sent after the link was deleted", sent, len(*events))

	for _, secret := range []string{"a-secret-value", first, second} {
		for _, event := range *events {
			if strings.Contains(event.body, secret) {
				test.Errorf("secret value in event: %s", event.body)
			}
		}
		if strings.Contains(logs.String(), secret) {
			test.Errorf("secret value logged")
		}
	}
}

func TestNoEventCarriesASecret(test *testing.T) {
	datastore, events, _ := loganneTestDatastore(test, "production")
	key := link(test, datastore)
	assertNoError(test, datastore.updateCredential("lucos_test", "production", "SECRET", "a-secret-value"))
	assertNoError(test, datastore.updateLinkedCredential("lucos_test", "production", "lucos_server", "production", "thing:read"))
	linked := storedValue(test, datastore, "lucos_test", "production", "KEY_LUCOS_SERVER")
	assertNoError(test, datastore.deleteCredential("lucos_test", "production", "SECRET"))
	assertNoError(test, datastore.deleteLinkedCredential("lucos_test", "production", "lucos_server"))
	assertEqual(test, "Not every change sent its events", 8, len(*events))
	for _, event := range *events {
		for _, secret := range []string{"a-secret-value", linked, key} {
			if strings.Contains(event.body, secret) {
				test.Errorf("secret value in event: %s", event.body)
			}
		}
	}
}

func TestKeyLookupErrorsCarryNoSecret(test *testing.T) {
	datastore, events, _ := loganneTestDatastore(test, "production")
	key := link(test, datastore)
	stored := []byte{}
	assertNoError(test, datastore.db.Get(&stored, "SELECT encryptedvalue FROM linked_credential"))
	stored[len(stored)-1] ^= 1
	datastore.db.MustExec("UPDATE linked_credential SET encryptedvalue = $1", stored)

	_, corrupt := datastore.getLoganneKey("production")
	_, missing := datastore.getLoganneKey("development")
	_, unset := datastore.getLoganneKey("")
	datastore.db.Close()
	_, closed := datastore.getLoganneKey("production")
	for _, err := range []error{corrupt, missing, unset, closed} {
		if err == nil {
			test.Fatal("expected an error")
		}
		if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), string(stored)) {
			test.Errorf("stored value in error: %s", err)
		}
	}
	assertEqual(test, "Unexpected events", 2, len(*events))
}
