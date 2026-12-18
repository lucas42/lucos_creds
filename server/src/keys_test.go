package main
import (
	"testing"
	"os"
	"golang.org/x/crypto/ssh"
)


/**
 * Check that generateKeyPair() can generate key pairs without error, and that it creates a different key pair each time
 */
func TestKeyPairGeneration(test *testing.T) {
	privateKeyBytes, publicKeyBytes, err := generateKeyPair()
	assertNoError(test, err)

	// Check the private key can be parsed
	_, err = ssh.ParseRawPrivateKey(privateKeyBytes)
	assertNoError(test, err)

	// Check the public key can be parsed
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey(publicKeyBytes)
	assertNoError(test, err)

	// Generate a second pair and check it's different
	secondPrivateKeyBytes, secondPublicKeyBytes, err := generateKeyPair()
	assertNoError(test, err)
	_, err = ssh.ParseRawPrivateKey(secondPrivateKeyBytes)
	assertNoError(test, err)
	secondPublicKey, _, _, _, err := ssh.ParseAuthorizedKey(secondPublicKeyBytes)
	assertNoError(test, err)

	assertNotEqual(test, "Same private key returned twice", string(privateKeyBytes), string(secondPrivateKeyBytes))
	assertNotEqual(test, "Same public key returned twice", string(publicKeyBytes), string(secondPublicKeyBytes))
	assertNotEqual(test, "Public keys have same marshalled value", string(publicKey.Marshal()), string(secondPublicKey.Marshal()))
}

func TestSavingSSHKeyToDisk(test *testing.T) {
	filePath := "test.keys"
	defer os.Remove(filePath)
	defer os.Remove(filePath+".pub")


	// Ensure the file doesn't exist to begin with
	os.Remove(filePath)


	signer := getCreateSshSigner(filePath)

	// Check the file now exists
	fileInfo, err := os.Lstat(filePath)
	assertNoError(test, err)

	// Make sure the permissions on private key are locked to just this user
	assertEqual(test, "Incorrect permissions on private key", "-rwx------", fileInfo.Mode().String())

	// Check the public key file now exists
	publicFileInfo, err := os.Lstat(filePath+".pub")
	assertNoError(test, err)

	// The permissions on the public key can be more open
	assertEqual(test, "Incorrect permissions on public key", "-rwxr-xr-x", publicFileInfo.Mode().String())

	// Create another signer.  This should have the same public key as the first
	secondSigner := getCreateSshSigner(filePath)
	assertEqual(test, "different keys associated with signers from same file path", string(signer.PublicKey().Marshal()), string(secondSigner.PublicKey().Marshal()))

}
func TestCreatingDataKey(test *testing.T) {
	filePath := "test.data_key"
	defer os.Remove(filePath)

	// Ensure the file doesn't exist to begin with
	os.Remove(filePath)


	firstBlockCipher := getCreateBlockCipher(filePath)

	// Check the file now exists
	fileInfo, err := os.Lstat(filePath)
	assertNoError(test, err)

	// Make sure the permissions on the data key file are locked to just this user
	assertEqual(test, "Incorrect permissions on private key", "-rwx------", fileInfo.Mode().String())

	// Create another block cipher.  This should use the same key, so can decrypt something the first encrypted
	secondBlockCipher := getCreateBlockCipher(filePath)
	testCredential := SimpleCredential{PlainValue:"somereallysecretstuff"}
	testCredential.encrypt(firstBlockCipher)
	assertEqual(test, "encrypt function didn't blank plainvalue", "", testCredential.PlainValue)
	testCredential.decrypt(secondBlockCipher)
	assertEqual(test, "Decryption didn't get back to orginal plaintext", "somereallysecretstuff", testCredential.PlainValue)

}

/**
 * Tests that the authorized_keys file in the repo can be parsed without blowing up
 */
func TestAuthorizedKeys(test *testing.T) {
	dir := test.TempDir()
	sidecars := map[string]string{
		"lucos_creds_ui":           dir + "/ui_key",
		"lucos_creds_configy_sync": dir + "/configy_sync_key",
	}
	keyMap, permissionsMap := parseAuthorizedKeys("authorized_keys", sidecars)
	assertEqual(test, "Unexpected number of keys found in authorized_keys files", 5, len(keyMap))
	assertEqual(test, "lucos-agent-coding-sandbox should be restricted to development and test environments", "development,test", permissionsMap["lucos-agent-coding-sandbox"].Extensions["allowed-environment"])
	assertEqual(test, "lucas should have no environment restrictions", "", permissionsMap["lucas"].Extensions["allowed-environment"])

	// Keys are generated on first parse and reused on the next
	secondKeyMap, _ := parseAuthorizedKeys("authorized_keys", sidecars)
	assertEqual(test, "sidecar key changed between parses", string(keyMap["lucos_creds_ui"].Marshal()), string(secondKeyMap["lucos_creds_ui"].Marshal()))
	fileInfo, err := os.Lstat(sidecars["lucos_creds_ui"])
	assertNoError(test, err)
	assertEqual(test, "Incorrect permissions on sidecar key", "-rw-------", fileInfo.Mode().String())
}

func writeAuthorizedKeys(test *testing.T, content string) string {
	path := test.TempDir() + "/authorized_keys"
	assertNoError(test, os.WriteFile(path, []byte(content), 0600))
	return path
}

func TestKeylessLineForNonSidecarFails(test *testing.T) {
	sidecars := map[string]string{"sidecar": test.TempDir() + "/key"}
	_, _, err := loadAuthorizedKeys(writeAuthorizedKeys(test, "sidecar\nsomeone_else\n"), sidecars)
	if err == nil {
		test.Error("Expected an error for a keyless line for a non-sidecar principal")
	}
}

func TestMissingSidecarPrincipalFails(test *testing.T) {
	sidecars := map[string]string{"sidecar": test.TempDir() + "/key"}
	_, _, err := loadAuthorizedKeys(writeAuthorizedKeys(test, ""), sidecars)
	if err == nil {
		test.Error("Expected an error when a sidecar principal has no line")
	}
}

func TestUnparseableSidecarKeyFails(test *testing.T) {
	keyPath := test.TempDir() + "/key"
	assertNoError(test, os.WriteFile(keyPath, []byte("not a key"), 0600))
	_, _, err := loadAuthorizedKeys(writeAuthorizedKeys(test, "sidecar\n"), map[string]string{"sidecar": keyPath})
	if err == nil {
		test.Error("Expected an error for an unparseable existing key")
	}
	contents, _ := os.ReadFile(keyPath)
	assertEqual(test, "Unparseable key was overwritten", "not a key", string(contents))
}
