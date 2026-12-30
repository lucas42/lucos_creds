package main

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Sends a single SFTP READ, without an OPEN first, and returns the reply's type and body
func sftpRead(test *testing.T, client *ssh.Client, handle string) (byte, string) {
	channel, requests, err := client.OpenChannel("session", nil)
	assertNoError(test, err)
	defer channel.Close()
	go ssh.DiscardRequests(requests)
	// In the background, as the server only replies once it has had the INIT packet
	go channel.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"}))

	send := func(packetType byte, body []byte) {
		_, err := channel.Write(ssh.Marshal(struct{ Data []byte }{append([]byte{packetType}, body...)}))
		assertNoError(test, err)
	}
	receive := func() (byte, string) {
		buffer := make([]byte, 65536)
		n, err := channel.Read(buffer)
		assertNoError(test, err)
		if n < 5 {
			test.Fatalf("Reply too short: %d bytes", n)
		}
		return buffer[4], string(buffer[5:n])
	}
	send(1, []byte{0, 0, 0, 3}) // SSH_FXP_INIT
	receive()
	send(5, ssh.Marshal(struct { // SSH_FXP_READ
		Id        uint32
		Handle    string
		Offset    uint64
		MaxLength uint32
	}{1, handle, 0, 60000}))
	return receive()
}

func TestSftpReadChecksEnvironment(test *testing.T) {
	serverSigner, _ := getKeyAndSigner(test)
	clientSigner, _ := getKeyAndSigner(test)
	datastore := initDatastore(TEST_DBPATH, TEST_SERVERKEYPATH, MockLoganne{}, nil)
	defer os.Remove(TEST_DBPATH)
	defer os.Remove(TEST_SERVERKEYPATH)
	assertNoError(test, datastore.updateCredential("lucos_test", "production", "SOME_KEY", "dummy-production-value"))
	assertNoError(test, datastore.updateCredential("lucos_test", "development", "SOME_KEY", "dummy-development-value"))
	closeServer := mustStartSftpServer(test, serverSigner, datastore,
		map[string]ssh.PublicKey{TEST_USER: clientSigner.PublicKey()},
		map[string]ssh.Permissions{TEST_USER: {Extensions: map[string]string{"allowed-environment": "development,test"}}},
	)
	defer closeServer()
	client, err := ssh.Dial("tcp", "127.0.0.1:"+TEST_PORT, &ssh.ClientConfig{User: TEST_USER, Auth: []ssh.AuthMethod{ssh.PublicKeys(clientSigner)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	assertNoError(test, err)
	defer client.Close()

	for _, handle := range []string{"lucos_test/production/.env", "lucos_test//.env", "nonsense"} {
		packetType, body := sftpRead(test, client, handle)
		assertEqual(test, "Expected a status reply for "+handle, byte(101), packetType)
		if !strings.Contains(body, "not permitted") || strings.Contains(body, "dummy-") {
			test.Errorf("Expected a refusal for %s, got %q", handle, body)
		}
	}

	packetType, body := sftpRead(test, client, "lucos_test/development/.env")
	assertEqual(test, "Expected a data reply for an allowed environment", byte(103), packetType)
	if !strings.Contains(body, "dummy-development-value") {
		test.Errorf("Expected the development values, got %q", body)
	}
}
