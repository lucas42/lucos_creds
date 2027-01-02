package main
import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"runtime/debug"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"golang.org/x/crypto/ssh"
)

func assertEqual(test *testing.T, message string, expected interface{}, actual interface{}) {
	if !reflect.DeepEqual(expected, actual) {
		test.Errorf("%s. Expected: %s, Actual: %s.", message, expected, actual)
	}
}
func assertNotEqual(test *testing.T, message string, expected interface{}, actual interface{}) {
	if reflect.DeepEqual(expected, actual) {
		test.Errorf("%s. Expected: %s, Actual: %s.", message, expected, actual)
	}
}
func assertNoError(test *testing.T, err error) {
	if err != nil {
		test.Errorf("Error returned: %s", err)
		debug.PrintStack()
	}
}
func assertMapContains(test *testing.T, message string, expected string, actual map[string]string ) {
	_, contains := actual[expected]
	if !contains {
		test.Errorf("%s. Expected key: %s missing from map: %s", message, expected, actual)
	}
}
func assertMapNotContains(test *testing.T, message string, expected string, actual map[string]string ) {
	_, contains := actual[expected]
	if contains {
		test.Errorf("%s. Expected key: %s found in map: %s", message, expected, actual)
	}
}
func assertSshCommandReturnsOutput(test *testing.T, command string, expected_output string) {
	cmd := exec.Command(
		"/usr/bin/ssh",
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-p "+TEST_PORT,
		TEST_USER+"@localhost",
		command,
	)
	assertCommandOutput(test, cmd, StatusOk, expected_output, "")
}
func assertSshCommandReturnsError(test *testing.T, command string, expected_exitcode int, expected_output string) {
	cmd := exec.Command(
		"/usr/bin/ssh",
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-p "+TEST_PORT,
		TEST_USER+"@localhost",
		command,
	)
	assertCommandOutput(test, cmd, expected_exitcode, expected_output, "")
}
func assertCommandOutput(test *testing.T, cmd *exec.Cmd, expected_exitcode int, expected_stdout string, expected_stderr string) {
	stdout, err := cmd.StdoutPipe()
	assertNoError(test, err)
	stderr, err := cmd.StderrPipe()
	assertNoError(test, err)
	err = cmd.Start()
	assertNoError(test, err)
	stdout_output, err := io.ReadAll(stdout)
	assertNoError(test, err)
	stderr_output, err := io.ReadAll(stderr)
	assertNoError(test, err)
	err = cmd.Wait()
	if (expected_exitcode == StatusOk) {
		assertNoError(test, err)
	} else {
		if err == nil {
			test.Errorf("Command didn't return an error")
		}
		exitError, ok := err.(*exec.ExitError)
		if ok && expected_exitcode != exitError.ExitCode() {
			test.Errorf("Unexpected exit code from command. Expected: %d, Actual: %d.", expected_exitcode, exitError.ExitCode())
		}
	}
	assertEqual(test, "Unexpected stdout from command", expected_stdout, string(stdout_output))
	assertEqual(test, "Unexpected stderr from command", expected_stderr, string(stderr_output))
}
// assertScpDenied runs an scp read that should be rejected and verifies:
//  (1) the command exits non-zero (access was denied), and
//  (2) no credential content was written to the destination.
//
// It deliberately does NOT assert the exact exit code or stderr message because
// scp reports connection-close errors differently across OpenSSH versions and under
// CI load (e.g. exit 255 + "Connection closed" vs exit 1 + "lost connection").
func assertScpDenied(test *testing.T, path string) {
	test.Helper()
	destFile := "denied_scp_test.env"
	defer os.Remove(destFile)
	cmd := exec.Command(
		"/usr/bin/scp",
		"-s", // Needed for OpenSSH 8.9 which doesn't default to SFTP (can remove for OpenSSH9.0 and above)
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-P "+TEST_PORT,
		TEST_USER+"@localhost:"+path,
		destFile,
	)
	if err := cmd.Run(); err == nil {
		test.Errorf("scp read of %q should have failed (access denied) but exited 0", path)
	}
	if _, statErr := os.Stat(destFile); statErr == nil {
		contents, _ := os.ReadFile(destFile)
		if len(contents) > 0 {
			test.Errorf("credential content leaked from %q: destination file has %d bytes", path, len(contents))
		}
	}
}
func assertScpCommandReturnsContent(test *testing.T, path string, expected_content string) {
	testFileName := "test.env"
	cmd := exec.Command(
		"/usr/bin/scp",
		"-s", // Needed for OpenSSH 8.9 which doesn't default to SFTP (can remove for OpenSSH9.0 and above)
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-i"+TEST_CLIENTKEYPATH,
		"-P "+TEST_PORT,
		TEST_USER+"@localhost:"+path,
		testFileName, // would prefer to send straight to /dev/stdout, then read cmd.Output(), but that causes weird errors on my laptop
	);
	err := cmd.Run()
	assertNoError(test, err)
	contents, err := os.ReadFile(testFileName)
	assertNoError(test, err)
	err = os.Remove(testFileName)
	assertNoError(test, err)

	assertEqual(test, "Unexpected content of "+path, expected_content, string(contents))
}

// TestIsPreVersionExchangeDisconnect verifies that connections closed before the
// SSH version exchange (healthcheck probes, TCP-only scanners) are classified as
// benign and logged at DEBUG, while genuine SSH handshake failures remain at WARN.
func TestIsPreVersionExchangeDisconnect(test *testing.T) {
	cases := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "io.EOF is pre-version-exchange (nc -z probe)",
			err:      io.EOF,
			expected: true,
		},
		{
			name:     "io.ErrUnexpectedEOF is pre-version-exchange",
			err:      io.ErrUnexpectedEOF,
			expected: true,
		},
		{
			name:     "connection reset by peer is pre-version-exchange",
			err:      fmt.Errorf("read tcp 127.0.0.1:2202->127.0.0.1:33112: read: connection reset by peer"),
			expected: true,
		},
		{
			name:     "wrapped io.EOF is pre-version-exchange",
			err:      fmt.Errorf("transport: %w", io.EOF),
			expected: true,
		},
		{
			name:     "SSH handshake failure is NOT pre-version-exchange",
			err:      fmt.Errorf("ssh: handshake failed: ssh: no common algorithm for host key; client offered: [ssh-ed25519]"),
			expected: false,
		},
		{
			name:     "auth rejection is NOT pre-version-exchange",
			err:      fmt.Errorf("ssh: unable to authenticate, attempted methods [publickey], no supported methods remain"),
			expected: false,
		},
	}
	for _, tc := range cases {
		test.Run(tc.name, func(t *testing.T) {
			assertEqual(t, tc.name, tc.expected, isPreVersionExchangeDisconnect(tc.err))
		})
	}
}

func TestMain(m *testing.M) {
	// Only let errors through, to keep the output readable
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	os.Exit(m.Run())
}

const (
	TEST_PORT = "2222"
	TEST_USER = "bob"
	TEST_DBPATH = "test_db.sqlite"
	TEST_SERVERKEYPATH = "test_data.key"
	TEST_CLIENTKEYPATH = "test.id_eddsa"
)

/**
 * Convenience method for generating a keypair and getting a signer for it
 */
func getKeyAndSigner(test *testing.T) (signer ssh.Signer, privateKeyBytes []byte) {
	privateKeyBytes, _, err := generateKeyPair()
	assertNoError(test, err)
	signer, err = ssh.ParsePrivateKey(privateKeyBytes)
	assertNoError(test, err)
	return
}

// Starts a server on TEST_PORT, failing the test if it can't, and returns its close function
func mustStartSftpServer(test *testing.T, serverSigner ssh.Signer, datastore Datastore, authorizedUsers map[string]ssh.PublicKey, userPermissions map[string]ssh.Permissions) func() {
	test.Helper()
	_, closeServer, err := startSftpServer(TEST_PORT, serverSigner, datastore, authorizedUsers, userPermissions)
	if err != nil {
		test.Fatalf("Failed to start server: %s", err)
	}
	return closeServer
}

func TestPortCanBeReboundOnceClosed(test *testing.T) {
	serverSigner, _ := getKeyAndSigner(test)
	for i := 0; i < 50; i++ {
		mustStartSftpServer(test, serverSigner, Datastore{}, nil, nil)()
	}
}

func TestStartReturnsErrorWhenPortInUse(test *testing.T) {
	serverSigner, _ := getKeyAndSigner(test)
	defer mustStartSftpServer(test, serverSigner, Datastore{}, nil, nil)()
	_, _, err := startSftpServer(TEST_PORT, serverSigner, Datastore{}, nil, nil)
	if err == nil {
		test.Fatal("Expected an error binding a port which is already in use")
	}
}

/**
 * Convenience method to start a server with default test parameters
 * Authorises a single user whose private key is stored in TEST_CLIENTPATH
 * Returns a function of cleanup tasks which should be deferred until the end of the test
 */
func startTestServer(test *testing.T) (func()) {
	serverSigner, _ := getKeyAndSigner(test)
	clientSigner, clientPrivateKey := getKeyAndSigner(test)
	closeServer := mustStartSftpServer(test, serverSigner, initDatastore(TEST_DBPATH, TEST_SERVERKEYPATH, MockLoganne{}, nil), map[string]ssh.PublicKey{TEST_USER: clientSigner.PublicKey()}, map[string]ssh.Permissions{})

	err := os.WriteFile(TEST_CLIENTKEYPATH, clientPrivateKey, 0700)
	assertNoError(test, err)

	// Cleanup to defer to end of test
	return func() {
		closeServer()
		os.Remove(TEST_DBPATH)
		os.Remove(TEST_SERVERKEYPATH)
		os.Remove(TEST_CLIENTKEYPATH)
	}
}

func TestWriteReadEnvFile(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test/production/BORING_KEY=yellow", "")
	assertSshCommandReturnsOutput(test, "lucos_test/production/OTHERKEY=green", "")
	assertScpCommandReturnsContent(test, "lucos_test/production/.env", "BORING_KEY=\"yellow\"\nENVIRONMENT=\"production\"\nOTHERKEY=\"green\"\nSYSTEM=\"lucos_test\"\n")

}
// Requests a file which isn't available on the server
func TestReadMissingFile(test *testing.T) {
	defer startTestServer(test)()
	assertScpDenied(test, "unknown_file.txt")
}
// Tries to log in as a user who isn't on the authorised list
func TestInvalidUser(test *testing.T) {
	defer startTestServer(test)()
	cmd := exec.Command(
		"/usr/bin/scp",
		"-s", // Needed for OpenSSH 8.9 which doesn't default to SFTP (can remove for OpenSSH9.0 and above)
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-P "+TEST_PORT,
		"bobby@localhost:.env",
		"/dev/null", // would prefer to send straight to /dev/stdout, then read cmd.Output(), but that causes weird errors on my laptop
	);
	assertCommandOutput(test, cmd, 255, "", "bobby@localhost: Permission denied (publickey).\r\n/usr/bin/scp: Connection closed\r\n")
}
// Tries to log in with a private key not linked to any authorised public key
func TestWrongKey(test *testing.T) {
	defer startTestServer(test)()
	_, incorrectClientPrivateKey := getKeyAndSigner(test)
	err := os.WriteFile(TEST_CLIENTKEYPATH, incorrectClientPrivateKey, 0700)
	assertNoError(test, err)
	cmd := exec.Command(
		"/usr/bin/scp",
		"-s", // Needed for OpenSSH 8.9 which doesn't default to SFTP (can remove for OpenSSH9.0 and above)
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-P "+TEST_PORT,
		TEST_USER+"@localhost:/lucos_test/production.env",
		"/dev/null", // would prefer to send straight to /dev/stdout, then read cmd.Output(), but that causes weird errors on my laptop
	);
	assertCommandOutput(test, cmd, 255, "", "bob@localhost: Permission denied (publickey).\r\n/usr/bin/scp: Connection closed\r\n")
}
// Tries to log in as Bob, using Alice's private key
func TestDifferentUsersKey(test *testing.T) {
	defer os.Remove(TEST_DBPATH)
	defer os.Remove(TEST_SERVERKEYPATH)
	serverSigner, _ := getKeyAndSigner(test)
	aliceSigner, alicePrivateKey := getKeyAndSigner(test)
	bobSigner, _ := getKeyAndSigner(test)
	closeServer := mustStartSftpServer(test, serverSigner, initDatastore(TEST_DBPATH, TEST_SERVERKEYPATH, MockLoganne{}, nil), map[string]ssh.PublicKey{"alice": aliceSigner.PublicKey(), "bob": bobSigner.PublicKey()}, map[string]ssh.Permissions{})
	defer closeServer()

	err := os.WriteFile(TEST_CLIENTKEYPATH, alicePrivateKey, 0700)
	assertNoError(test, err)
	cmd := exec.Command(
		"/usr/bin/scp",
		"-s", // Needed for OpenSSH 8.9 which doesn't default to SFTP (can remove for OpenSSH9.0 and above)
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-P "+TEST_PORT,
		"bob@localhost:.env",
		"/dev/null", // would prefer to send straight to /dev/stdout, then read cmd.Output(), but that causes weird errors on my laptop
	);
	assertCommandOutput(test, cmd, 255, "", "bob@localhost: Permission denied (publickey).\r\n/usr/bin/scp: Connection closed\r\n")
}

func TestStatePersistsRestart(test *testing.T) {
	serverSigner, _ := getKeyAndSigner(test)
	defer os.Remove(TEST_DBPATH)
	defer os.Remove(TEST_SERVERKEYPATH)
	clientSigner, clientPrivateKey := getKeyAndSigner(test)
	closeFirstServer := mustStartSftpServer(test, serverSigner, initDatastore(TEST_DBPATH, TEST_SERVERKEYPATH, MockLoganne{}, nil), map[string]ssh.PublicKey{TEST_USER: clientSigner.PublicKey()}, map[string]ssh.Permissions{})

	err := os.WriteFile(TEST_CLIENTKEYPATH, clientPrivateKey, 0700)
	assertNoError(test, err)
	defer os.Remove(TEST_CLIENTKEYPATH)

	assertSshCommandReturnsOutput(test, "lucos_test/production/BORING_KEY=yellow", "")


	closeFirstServer()
	closeSecondServer := mustStartSftpServer(test, serverSigner, initDatastore(TEST_DBPATH, TEST_SERVERKEYPATH, MockLoganne{}, nil), map[string]ssh.PublicKey{TEST_USER: clientSigner.PublicKey()}, map[string]ssh.Permissions{})
	defer closeSecondServer()

	assertSshCommandReturnsOutput(test, "lucos_test/production/OTHERKEY=green", "")
	assertScpCommandReturnsContent(test, "lucos_test/production/.env", "BORING_KEY=\"yellow\"\nENVIRONMENT=\"production\"\nOTHERKEY=\"green\"\nSYSTEM=\"lucos_test\"\n")
}
func TestCreateSimpleCredentialOverSSH(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test/production/BORING_KEY=lilac", "")
	assertSshCommandReturnsOutput(test, "lucos_test/production/COMPLEX_KEY=---BEGIN KEY---\nabc12523===\n---END KEY---\n", "") // Include value with equal signs in to ensure they get parsed properly
	assertScpCommandReturnsContent(test, "lucos_test/production/.env", "BORING_KEY=\"lilac\"\nCOMPLEX_KEY=\"---BEGIN KEY---\nabc12523===\n---END KEY---\n\"\nENVIRONMENT=\"production\"\nSYSTEM=\"lucos_test\"\n")
}
func TestCreateConfigCredentialOverSSH(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test/production/PORT=1234", "")
	assertScpCommandReturnsContent(test, "lucos_test/production/.env", "ENVIRONMENT=\"production\"\nPORT=\"1234\"\nSYSTEM=\"lucos_test\"\n")
}
func TestCreateLinkedCredentialOverSSH(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test_client/production => lucos_test_server/production", "")
	assertSshCommandReturnsOutput(test, "lucos_test_server/production/OTHERKEY=green", "")

	testFileName := "test_client.env"
	defer os.Remove(testFileName)
	cmd := exec.Command(
		"/usr/bin/scp",
		"-s", // Needed for OpenSSH 8.9 which doesn't default to SFTP (can remove for OpenSSH9.0 and above)
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-P "+TEST_PORT,
		TEST_USER+"@localhost:lucos_test_client/production/.env",
		testFileName, // would prefer to send straight to /dev/stdout, then read cmd.Output(), but that causes weird errors on my laptop
	);
	err := cmd.Run()
	assertNoError(test, err)
	contents, err := os.ReadFile(testFileName)
	assertNoError(test, err)
	keyvalues := strings.Split(string(contents), "\n")
	keyvalueparts := strings.Split(keyvalues[1], "=")
	assertEqual(test, "Linked Credential not set properly for client", "KEY_LUCOS_TEST_SERVER", keyvalueparts[0])
	sharedCredential := strings.Trim(keyvalueparts[1], "\"")

	assertScpCommandReturnsContent(test, "lucos_test_server/production/.env", "CLIENT_KEYS=\"lucos_test_client:production="+sharedCredential+"\"\nENVIRONMENT=\"production\"\nOTHERKEY=\"green\"\nSYSTEM=\"lucos_test_server\"\n")
}
func TestCreateLinkedCredentialWithScopeOverSSH(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test_client/production => lucos_test_server/production|photos:add", "")

	testFileName := "test_client_scope.env"
	defer os.Remove(testFileName)
	cmd := exec.Command(
		"/usr/bin/scp",
		"-s",
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-P "+TEST_PORT,
		TEST_USER+"@localhost:lucos_test_client/production/.env",
		testFileName,
	)
	err := cmd.Run()
	assertNoError(test, err)
	contents, err := os.ReadFile(testFileName)
	assertNoError(test, err)
	keyvalues := strings.Split(string(contents), "\n")
	keyvalueparts := strings.Split(keyvalues[1], "=")
	assertEqual(test, "Linked Credential not set properly for client", "KEY_LUCOS_TEST_SERVER", keyvalueparts[0])
	sharedCredential := strings.Trim(keyvalueparts[1], "\"")

	assertScpCommandReturnsContent(test, "lucos_test_server/production/.env", "CLIENT_KEYS=\"lucos_test_client:production="+sharedCredential+"|photos:add\"\nENVIRONMENT=\"production\"\nSYSTEM=\"lucos_test_server\"\n")
}

func TestLsShowsScopeOnClientCredential(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test_client/production => lucos_test_server/production|photos:add", "")

	// The scope and server_environment should appear in the ls output for the client credential so the UI can read them back
	output := ""
	cmd := exec.Command(
		"/usr/bin/ssh",
		"-o BatchMode=yes",
		"-o StrictHostKeyChecking=no",
		"-o UserKnownHostsFile=/dev/null",
		"-o LogLevel ERROR",
		"-i"+TEST_CLIENTKEYPATH,
		"-p "+TEST_PORT,
		TEST_USER+"@localhost",
		"ls lucos_test_client/production/KEY_LUCOS_TEST_SERVER",
	)
	stdout, err := cmd.Output()
	assertNoError(test, err)
	output = string(stdout)
	if !strings.Contains(output, `"scope":"photos:add"`) {
		test.Errorf("Expected ls output to contain scope, got: %s", output)
	}
	if !strings.Contains(output, `"server_environment":"production"`) {
		test.Errorf("Expected ls output to contain server_environment, got: %s", output)
	}
}

func TestCreateLinkedCredentialWithInvalidScopeOverSSH(test *testing.T) {
	defer startTestServer(test)()

	// Scope containing | (after the initial | env/scope delimiter) is not in the allowlist — must be rejected
	assertSshCommandReturnsError(test, "lucos_test_client/production => lucos_test_server/production|photos:add|read", StatusValidationError, "Validation Error: scope contains invalid character '|': only alphanumeric characters, colons, commas and hyphens are permitted\n")
}

func TestCreateLinkedCredentialWithHyphenatedScopeOverSSH(test *testing.T) {
	defer startTestServer(test)()

	// Hyphenated scopes (e.g. media-metadata:read) must be accepted — kebab-case domain names are part of the estate vocabulary
	assertSshCommandReturnsOutput(test, "lucos_test_client/production => lucos_test_server/production|media-metadata:read,media-metadata:write", "")
}

func TestDeleteCredentialOverSSH(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test_server/staging/SPECIAL=green", "")
	assertSshCommandReturnsOutput(test, "lucos_test_server/staging/SPECIAL=", "")
	assertScpCommandReturnsContent(test, "lucos_test_server/staging/.env", "ENVIRONMENT=\"staging\"\nSYSTEM=\"lucos_test_server\"\n")

}
func TestDeleteLinkedCredentialOverSSH(test *testing.T) {
	defer startTestServer(test)()

	// Create the linked credential first
	assertSshCommandReturnsOutput(test, "lucos_test_client/production => lucos_test_server/production", "")

	// Delete the linked credential
	assertSshCommandReturnsOutput(test, "rm lucos_test_client/production => lucos_test_server/production", "")

	// Verify client no longer has the linked key
	assertScpCommandReturnsContent(test, "lucos_test_client/production/.env", "ENVIRONMENT=\"production\"\nSYSTEM=\"lucos_test_client\"\n")

	// Verify server no longer has CLIENT_KEYS
	assertScpCommandReturnsContent(test, "lucos_test_server/production/.env", "ENVIRONMENT=\"production\"\nSYSTEM=\"lucos_test_server\"\n")
}

func TestLsOverSSH(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsOutput(test, "lucos_test/production/SINGLE_KEY=lilac", "")
	assertSshCommandReturnsOutput(test, "lucos_test/production/PORT=1234", "")
	assertSshCommandReturnsOutput(test, "ls", "[{\"system\":\"lucos_test\",\"environment\":\"production\"}]\n")
	assertSshCommandReturnsOutput(test, "ls lucos_test/production", "{\"ENVIRONMENT\":{\"system\":\"lucos_test\",\"environment\":\"production\",\"key\":\"ENVIRONMENT\",\"type\":\"built-in\"},\"PORT\":{\"system\":\"lucos_test\",\"environment\":\"production\",\"key\":\"PORT\",\"type\":\"config\"},\"SINGLE_KEY\":{\"system\":\"lucos_test\",\"environment\":\"production\",\"key\":\"SINGLE_KEY\",\"type\":\"simple\"},\"SYSTEM\":{\"system\":\"lucos_test\",\"environment\":\"production\",\"key\":\"SYSTEM\",\"type\":\"built-in\"}}\n")

	assertSshCommandReturnsOutput(test, "ls lucos_test/production/Single_key", "{\"system\":\"lucos_test\",\"environment\":\"production\",\"key\":\"SINGLE_KEY\",\"type\":\"simple\",\"value\":\"lilac\"}\n")
	assertSshCommandReturnsOutput(test, "ls lucos_test/production/POrT", "{\"system\":\"lucos_test\",\"environment\":\"production\",\"key\":\"PORT\",\"type\":\"config\",\"value\":\"1234\"}\n")
	assertSshCommandReturnsError(test, "ls lucos_test/production/UNKnoWN_KEY", StatusNotFound, "Can't find credential with key `UNKNOWN_KEY`\n")
}
func TestSyntaxErrors(test *testing.T) {
	defer startTestServer(test)()

	assertSshCommandReturnsError(test, "lucos_test/production/SINGLE_KEY/extra-param=whoknows", StatusBadSyntax, "Syntax Error: Unexpected number of slashes\n")
	assertSshCommandReturnsError(test, "lucos_test/production => lucos_test2/testing/extra-bit", StatusBadSyntax, "Syntax Error: Unexpected number of slashes\n")
	assertSshCommandReturnsError(test, "lucos_test/production => lucos_test2/testing => lucos_test2/staging", StatusBadSyntax, "Syntax Error: Unexpected number of arrows\n")
	assertSshCommandReturnsError(test, "ls lucos_test2/testing/KEYNAME/extra-param", StatusBadSyntax, "Syntax Error: Unexpected number of slashes\n")
	assertSshCommandReturnsError(test, "lucos_test2/testing/KEYNAME", StatusBadSyntax, "Syntax Error: No assignment character found\n")

}
func TestValidationErrors(test *testing.T) {
	defer startTestServer(test)()

	// Update Simple Credentials
	assertSshCommandReturnsError(test, "lucos_test/production/ENVIRONMENT=staging", StatusValidationError, "Validation Error: ENVIRONMENT is a reserved key\n")
	assertSshCommandReturnsError(test, "lucos_test/production/CLIENT_KEYS=123abc", StatusValidationError, "Validation Error: CLIENT_KEYS is a reserved key\n")
	assertSshCommandReturnsError(test, "lucos_test/production/SYSTEM=lucos_test", StatusValidationError, "Validation Error: SYSTEM is a reserved key\n")
	assertSshCommandReturnsError(test, "lucos_test/production/KEY_LUCOS_TEST_CLIENT=789xyz", StatusValidationError, "Validation Error: keys beginning KEY_ are reserved\n")

	// Delete Simple Credentials
	assertSshCommandReturnsError(test, "lucos_test/production/ENVIRONMENT=", StatusValidationError, "Validation Error: ENVIRONMENT is a reserved key\n")
	assertSshCommandReturnsError(test, "lucos_test/production/CLIENT_KEYS=", StatusValidationError, "Validation Error: CLIENT_KEYS is a reserved key\n")
	assertSshCommandReturnsError(test, "lucos_test/production/SYSTEM=", StatusValidationError, "Validation Error: SYSTEM is a reserved key\n")
	assertSshCommandReturnsError(test, "lucos_test/production/KEY_LUCOS_TEST_CLIENT=", StatusValidationError, "Validation Error: keys beginning KEY_ are reserved\n")

}
// Tests that a user restricted to a specific environment can access that environment
// but gets an explanatory error when trying to access a different environment
func TestEnvironmentRestrictedAccess(test *testing.T) {
	serverSigner, _ := getKeyAndSigner(test)
	clientSigner, clientPrivateKey := getKeyAndSigner(test)
	permissions := ssh.Permissions{Extensions: map[string]string{"allowed-environment": "development"}}
	closeServer := mustStartSftpServer(test, serverSigner,
		initDatastore(TEST_DBPATH, TEST_SERVERKEYPATH, MockLoganne{}, nil),
		map[string]ssh.PublicKey{TEST_USER: clientSigner.PublicKey()},
		map[string]ssh.Permissions{TEST_USER: permissions},
	)
	defer closeServer()
	defer os.Remove(TEST_DBPATH)
	defer os.Remove(TEST_SERVERKEYPATH)

	err := os.WriteFile(TEST_CLIENTKEYPATH, clientPrivateKey, 0700)
	assertNoError(test, err)
	defer os.Remove(TEST_CLIENTKEYPATH)

	// Writing to the allowed environment should work
	assertSshCommandReturnsOutput(test, "lucos_test/development/DEVKEY=devvalue", "")

	// Writing to a different environment should fail with an explanatory error
	assertSshCommandReturnsError(test, "lucos_test/production/PRODKEY=prodvalue", StatusValidationError, "Access to `production` environment is not permitted for this key\n")

	// Reading credentials from the allowed environment should work
	assertScpCommandReturnsContent(test, "lucos_test/development/.env", "DEVKEY=\"devvalue\"\nENVIRONMENT=\"development\"\nSYSTEM=\"lucos_test\"\n")

	// ls with no args should only show the allowed environment's entries
	assertSshCommandReturnsOutput(test, "ls", "[{\"system\":\"lucos_test\",\"environment\":\"development\"}]\n")

	// ls on a different environment should fail with an explanatory error
	assertSshCommandReturnsError(test, "ls lucos_test/production", StatusValidationError, "Access to `production` environment is not permitted for this key\n")

	// ls <system>/<env>/<key> on a forbidden environment should fail with an explanatory error
	assertSshCommandReturnsError(test, "ls lucos_test/production/DEVKEY", StatusValidationError, "Access to `production` environment is not permitted for this key\n")

	// Reading credentials (via SFTP/SCP) from a forbidden environment should fail
	assertScpDenied(test, "lucos_test/production/.env")

	// Linking credentials where either environment is outside the allowed environment should fail
	assertSshCommandReturnsError(test, "lucos_test_client/production => lucos_test_server/production", StatusValidationError, "Access to environments outside of `development` is not permitted for this key\n")

	// Linking credentials where client is allowed but server is forbidden should also fail
	assertSshCommandReturnsError(test, "lucos_test_client/development => lucos_test_server/production", StatusValidationError, "Access to environments outside of `development` is not permitted for this key\n")
}

// Tests that a key restricted to a comma-separated set of environments can access
// every environment in that set, and is denied access to any environment outside it.
func TestMultiEnvironmentRestrictedAccess(test *testing.T) {
	serverSigner, _ := getKeyAndSigner(test)
	clientSigner, clientPrivateKey := getKeyAndSigner(test)
	permissions := ssh.Permissions{Extensions: map[string]string{"allowed-environment": "development,test"}}
	closeServer := mustStartSftpServer(test, serverSigner,
		initDatastore(TEST_DBPATH, TEST_SERVERKEYPATH, MockLoganne{}, nil),
		map[string]ssh.PublicKey{TEST_USER: clientSigner.PublicKey()},
		map[string]ssh.Permissions{TEST_USER: permissions},
	)
	defer closeServer()
	defer os.Remove(TEST_DBPATH)
	defer os.Remove(TEST_SERVERKEYPATH)

	err := os.WriteFile(TEST_CLIENTKEYPATH, clientPrivateKey, 0700)
	assertNoError(test, err)
	defer os.Remove(TEST_CLIENTKEYPATH)

	// Writing to the first allowed environment should work
	assertSshCommandReturnsOutput(test, "lucos_test/development/DEVKEY=devvalue", "")

	// Writing to the second allowed environment should also work
	assertSshCommandReturnsOutput(test, "lucos_test/test/TESTKEY=testvalue", "")

	// Writing to a third (denied) environment should fail
	assertSshCommandReturnsError(test, "lucos_test/production/PRODKEY=prodvalue", StatusValidationError, "Access to `production` environment is not permitted for this key\n")

	// Reading from the first allowed environment should work
	assertScpCommandReturnsContent(test, "lucos_test/development/.env", "DEVKEY=\"devvalue\"\nENVIRONMENT=\"development\"\nSYSTEM=\"lucos_test\"\n")

	// Reading from the second allowed environment should work
	assertScpCommandReturnsContent(test, "lucos_test/test/.env", "ENVIRONMENT=\"test\"\nSYSTEM=\"lucos_test\"\nTESTKEY=\"testvalue\"\n")

	// Reading from a denied environment should fail
	assertScpDenied(test, "lucos_test/production/.env")

	// ls with no args should show both allowed environments
	assertSshCommandReturnsOutput(test, "ls", "[{\"system\":\"lucos_test\",\"environment\":\"development\"},{\"system\":\"lucos_test\",\"environment\":\"test\"}]\n")

	// ls on the first allowed environment should work
	assertSshCommandReturnsOutput(test, "ls lucos_test/development/DEVKEY", "{\"system\":\"lucos_test\",\"environment\":\"development\",\"key\":\"DEVKEY\",\"type\":\"simple\",\"value\":\"devvalue\"}\n")

	// ls on the second allowed environment should work
	assertSshCommandReturnsOutput(test, "ls lucos_test/test/TESTKEY", "{\"system\":\"lucos_test\",\"environment\":\"test\",\"key\":\"TESTKEY\",\"type\":\"simple\",\"value\":\"testvalue\"}\n")

	// ls on a denied environment should fail
	assertSshCommandReturnsError(test, "ls lucos_test/production", StatusValidationError, "Access to `production` environment is not permitted for this key\n")

	// Linking credentials within an allowed environment should work
	assertSshCommandReturnsOutput(test, "lucos_test_client/development => lucos_test_server/development", "")

	// Linking credentials within the other allowed environment should work
	assertSshCommandReturnsOutput(test, "lucos_test_client/test => lucos_test_server/test", "")

	// Linking credentials where either environment is outside the allowed set should fail
	assertSshCommandReturnsError(test, "lucos_test_client/production => lucos_test_server/production", StatusValidationError, "Access to environments outside of `development,test` is not permitted for this key\n")

	// Cross-env link (client in set, server outside) should also fail
	assertSshCommandReturnsError(test, "lucos_test_client/development => lucos_test_server/production", StatusValidationError, "Access to environments outside of `development,test` is not permitted for this key\n")

	// rm (delete) from an allowed environment should succeed
	assertSshCommandReturnsOutput(test, "rm lucos_test_client/development => lucos_test_server/development", "")

	// rm (delete) from a denied environment should fail
	assertSshCommandReturnsError(test, "rm lucos_test_client/production => lucos_test_server/production", StatusValidationError, "Access to environments outside of `development,test` is not permitted for this key\n")
}

// Tests that many simultaneous SCP fetches all return complete, correct results.
// This guards against concurrency issues in the SQLite layer under high load.
func TestConcurrentEnvFileReads(test *testing.T) {
	defer startTestServer(test)()

	// Set up a known credential set
	assertSshCommandReturnsOutput(test, "lucos_concurrent/production/ALPHA=value1", "")
	assertSshCommandReturnsOutput(test, "lucos_concurrent/production/BETA=value2", "")
	assertSshCommandReturnsOutput(test, "lucos_concurrent/production/GAMMA=value3", "")

	expected := "ALPHA=\"value1\"\nBETA=\"value2\"\nENVIRONMENT=\"production\"\nGAMMA=\"value3\"\nSYSTEM=\"lucos_concurrent\"\n"

	const concurrency = 20
	var wg sync.WaitGroup
	errors := make(chan error, concurrency)

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			testFileName := fmt.Sprintf("concurrent_test_%d.env", idx)
			defer os.Remove(testFileName)

			cmd := exec.Command(
				"/usr/bin/scp",
				"-s",
				"-o BatchMode=yes",
				"-o StrictHostKeyChecking=no",
				"-o UserKnownHostsFile=/dev/null",
				"-i"+TEST_CLIENTKEYPATH,
				"-P "+TEST_PORT,
				TEST_USER+"@localhost:lucos_concurrent/production/.env",
				testFileName,
			)
			if err := cmd.Run(); err != nil {
				errors <- fmt.Errorf("scp failed (goroutine %d): %v", idx, err)
				return
			}
			contents, err := os.ReadFile(testFileName)
			if err != nil {
				errors <- fmt.Errorf("ReadFile failed (goroutine %d): %v", idx, err)
				return
			}
			if string(contents) != expected {
				errors <- fmt.Errorf("goroutine %d: unexpected contents: got %q, want %q", idx, string(contents), expected)
			}
		}(i)
	}

	wg.Wait()
	close(errors)

	for err := range errors {
		test.Error(err)
	}
}
