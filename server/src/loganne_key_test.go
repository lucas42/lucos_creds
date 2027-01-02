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

const testLoganneKey = "test-loganne-key"

// loganneTestDatastore returns a datastore which sends real events to a stub
// Loganne, along with what that received and what was logged.  The variable
// named by missing, if any, is left empty.
func loganneTestDatastore(test *testing.T, status int, missing string) (Datastore, *[]sentEvent, *bytes.Buffer) {
	events := &[]sentEvent{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*events = append(*events, sentEvent{r.Header.Get("Authorization"), string(body)})
		w.WriteHeader(status)
	}))
	test.Cleanup(server.Close)
	for name, value := range map[string]string{"SYSTEM": "lucos_creds", "LOGANNE_ENDPOINT": server.URL, "KEY_LUCOS_LOGANNE": testLoganneKey} {
		if name == missing {
			value = ""
		}
		test.Setenv(name, value)
	}
	logs := &bytes.Buffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	test.Cleanup(func() { slog.SetDefault(previous) })

	dir := test.TempDir()
	loganne := newLoganne("https://creds.example")
	datastore := initDatastore(filepath.Join(dir, "creds.sqlite"), filepath.Join(dir, "data_key"), loganne, nil)
	return datastore, events, logs
}

func storedValue(test *testing.T, datastore Datastore, system string, key string) string {
	credentials, err := datastore.getAllCredentialsBySystemEnvironment(system, "production")
	assertNoError(test, err)
	if credentials[key] == "" {
		test.Fatalf("no %s stored for %s", key, system)
	}
	return credentials[key]
}

// changeEverything makes each kind of change, returning the secrets involved
func changeEverything(test *testing.T, datastore Datastore) []string {
	assertNoError(test, datastore.updateCredential("lucos_test", "production", "SECRET", "a-secret-value"))
	assertNoError(test, datastore.updateLinkedCredential("lucos_test", "production", "lucos_server", "production", "thing:read"))
	linked := storedValue(test, datastore, "lucos_test", "KEY_LUCOS_SERVER")
	assertNoError(test, datastore.deleteCredential("lucos_test", "production", "SECRET"))
	assertNoError(test, datastore.deleteLinkedCredential("lucos_test", "production", "lucos_server"))
	return []string{"a-secret-value", linked, testLoganneKey}
}

func assertNoSecrets(test *testing.T, where string, text string, secrets []string) {
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			test.Errorf("secret value in %s", where)
		}
	}
}

func TestNoEventOrLogCarriesASecret(test *testing.T) {
	datastore, events, logs := loganneTestDatastore(test, http.StatusAccepted, "")
	secrets := changeEverything(test, datastore)
	assertEqual(test, "Not every change sent its events", 6, len(*events))
	for _, event := range *events {
		assertEqual(test, "Wrong key", "Bearer "+testLoganneKey, event.authorization)
		assertNoSecrets(test, "event", event.body, secrets)
	}
	assertNoSecrets(test, "logs", logs.String(), secrets)
}

func TestRejectedEventsAreLogged(test *testing.T) {
	datastore, _, logs := loganneTestDatastore(test, http.StatusUnauthorized, "")
	secrets := changeEverything(test, datastore)
	for _, expected := range []string{"level=ERROR", "type=credentialUpdated", "type=credentialDeleted", "status 401"} {
		if !strings.Contains(logs.String(), expected) {
			test.Errorf("%q not logged: %s", expected, logs)
		}
	}
	assertNoSecrets(test, "logs", logs.String(), secrets)
}

func TestRunsWithoutLoganneSettings(test *testing.T) {
	for _, missing := range []string{"SYSTEM", "LOGANNE_ENDPOINT", "KEY_LUCOS_LOGANNE"} {
		test.Run(missing, func(test *testing.T) {
			datastore, events, logs := loganneTestDatastore(test, http.StatusAccepted, missing)
			secrets := changeEverything(test, datastore)
			assertEqual(test, "Events sent", 0, len(*events))
			assertEqual(test, "Not every event logged as unsent", 6, strings.Count(logs.String(), `level=ERROR msg="Could not send event to Loganne"`))
			if !strings.Contains(logs.String(), missing+" environment variable not set") {
				test.Errorf("missing variable not named: %s", logs)
			}
			assertNoSecrets(test, "logs", logs.String(), secrets)
		})
	}
}
