package main

import (
	"testing"
	"net"
	"net/http"
	"fmt"
	"io/ioutil"

	loganneclient "github.com/lucas42/lucos_loganne_goclient"
)

var latestRequest *http.Request
var latestRequestBody string
var latestRequestError error

func mockLoganneEvent(w http.ResponseWriter, request *http.Request) {
	latestRequest = request
	body, err := ioutil.ReadAll(latestRequest.Body)
	latestRequestBody = string(body)
	latestRequestError = err
    fmt.Fprint(w, "Received")
}

var lastLoganneType string
var lastLoganneMessage string
var lastLoganneCredential NormalisedCredential
var lastLoganneSystem string
var lastLoganneEnvironment string
var lastLoganneKey string
var lastLoganneScope string
var loganneRequestCount int

type MockLoganne struct {}

func (mock MockLoganne) postCredentialUpdated(system string, environment string, key string) {
	lastLoganneType = "credentialUpdated"
	lastLoganneSystem = system
	lastLoganneEnvironment = environment
	lastLoganneKey = key
	loganneRequestCount++
}
func (mock MockLoganne) postCredentialDeleted(system string, environment string, key string) {
	lastLoganneType = "credentialDeleted"
	lastLoganneSystem = system
	lastLoganneEnvironment = environment
	lastLoganneKey = key
	loganneRequestCount++
}
func (mock MockLoganne) postLinkedCredentialUpdated(system string, environment string, key string, scope string) {
	lastLoganneType = "credentialUpdated"
	lastLoganneSystem = system
	lastLoganneEnvironment = environment
	lastLoganneKey = key
	lastLoganneScope = scope
	loganneRequestCount++
}

func TestLoganneEvent(test *testing.T) {
	listener, err := net.Listen("tcp", ":7999")
	assertNoError(test, err)
	loganneServer := &http.Server{
		Handler: http.HandlerFunc(mockLoganneEvent),
	}
	go loganneServer.Serve(listener)
	defer loganneServer.Close()
	test.Setenv("SYSTEM", "creds_test")
	test.Setenv("LOGANNE_ENDPOINT", "http://localhost:7999/events")
	loganne := Loganne{
		client:    loganneclient.NewWithKeyLookup(func() (string, error) { return "test-key", nil }),
		ui_domain: "http://127.0.0.1",
	}
	loganne.postCredentialUpdated("test_system", "testing", "SPECIAL_URL")

	assertEqual(test, "Loganne request made to wrong path", "/events", latestRequest.URL.Path)
	assertEqual(test,"Loganne request wasn't POST request", "POST", latestRequest.Method)

	assertNoError(test, latestRequestError)
	assertEqual(test, "Unexpected request body", `{"credential":{"system":"test_system","environment":"testing","key":"SPECIAL_URL"},"humanReadable":"Credential SPECIAL_URL updated in test_system (testing)","source":"creds_test","type":"credentialUpdated","url":"http://127.0.0.1/system/test_system/testing/SPECIAL_URL"}`, latestRequestBody)

	loganne.postCredentialDeleted("test_system", "staging", "SPECIAL_CODE")

	assertEqual(test, "Loganne request made to wrong path", "/events", latestRequest.URL.Path)
	assertEqual(test,"Loganne request wasn't POST request", "POST", latestRequest.Method)

	assertNoError(test, latestRequestError)
	assertEqual(test, "Unexpected request body", `{"credential":{"system":"test_system","environment":"staging","key":"SPECIAL_CODE"},"humanReadable":"Credential SPECIAL_CODE deleted from test_system (staging)","source":"creds_test","type":"credentialDeleted"}`, latestRequestBody)
}