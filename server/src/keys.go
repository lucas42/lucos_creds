package main
import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"golang.org/x/crypto/ssh"
)

/**
 * Attempts to get a private SSH key from the mounted docker volume
 * If that fails, a new public/private key pair is generated and saved to the volume
 *
 * @returns ssh.Signer
 * (No errors are returned - instead any failures log and then exit.  Nothing else in the programme is gonna work if this fails)
 */
func getCreateSshSigner(privateKeyPath string) (ssh.Signer) {
	publicKeyPath := privateKeyPath+".pub"
	privateKeyBytes, err := os.ReadFile(privateKeyPath)
	if err != nil {
		slog.Warn("Failed to load private SSH key, generating a new one")
		var publicKeyBytes []byte
		privateKeyBytes, publicKeyBytes, err = generateKeyPair()
		if err != nil {
			slog.Error("Failed to generate EdDSA keypair", slog.Any("error", err))
			os.Exit(4)
		}

		// Write private key to file
		err = os.WriteFile(privateKeyPath, privateKeyBytes, 0700)
		if err != nil {
			slog.Error("Failed to write private SSH key to filesystem", slog.Any("error", err))
			os.Exit(4)
		}

		// Write public key to file.
		err = os.WriteFile(publicKeyPath, publicKeyBytes, 0755)
		if err != nil {
			slog.Error("Failed to write public SSH key to filesystem", slog.Any("error", err))
			os.Exit(4)
		}
	}

	signer, err := ssh.ParsePrivateKey(privateKeyBytes)
	if err != nil {
		slog.Error("Failed to parse private SSH key", "privateKey", privateKeyBytes, slog.Any("error", err))
		os.Exit(5)
	}

	return signer
}

/**
 * Generates a new public/private key pair
 */
func generateKeyPair() (privateKeyBytes []byte, publicKeyBytes []byte, err error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}

	// Encode private key
	pemBlock, err := ssh.MarshalPrivateKey(crypto.PrivateKey(privateKey), "");
	if err != nil {
		return
	}
	privateKeyBytes = pem.EncodeToMemory(pemBlock)

	// Encode public key
	sshPublicKey, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		return
	}
	publicKeyBytes = ssh.MarshalAuthorizedKey(sshPublicKey)

	return
}

/**
 * Attempts to get a private cipher key from the mounted docker volume
 * If that fails, a new one is generated and saved to the volume
 *
 * @returns cipher.AEAD
 * (No errors are returned - instead any failures log and then exit.  Datastore won't work if this fails)
 */
func getCreateBlockCipher(keyPath string) (cipher.AEAD) {
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		slog.Warn("Failed to load private cipher key, generating a new one")
		keyBytes = make([]byte, 32)
		_, err := rand.Read(keyBytes)
		if err != nil {
			slog.Error("Failed generate random cipher key", slog.Any("error", err))
			os.Exit(6)
		}

		// Write private key to file
		err = os.WriteFile(keyPath, keyBytes, 0700)
		if err != nil {
			slog.Error("Failed to write private cipher key to filesystem", slog.Any("error", err))
			os.Exit(6)
		}
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		slog.Error("Failed to create AES cipher from key", slog.Any("error", err))
		os.Exit(6)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		slog.Error("Failed to cipher with Galois Counter Mode", slog.Any("error", err))
		os.Exit(6)
	}
	return gcm
}

// Internal principals whose keypairs the server generates itself. The private half lives on a volume shared read-only with that sidecar.
var sidecarKeyPaths = map[string]string{
	"lucos_creds_ui":           "/var/lib/creds_ui_ssh_key/id_ed25519",
	"lucos_creds_configy_sync": "/var/lib/creds_configy_sync_ssh_key/id_ed25519",
}

/**
 * Returns the public key for a sidecar, generating and saving the keypair if none exists yet.
 * An existing key file which can't be parsed is an error, never silently regenerated.
 */
func getCreateSidecarPublicKey(privateKeyPath string) (ssh.PublicKey, error) {
	privateKeyBytes, err := os.ReadFile(privateKeyPath)
	if errors.Is(err, os.ErrNotExist) {
		slog.Warn("No sidecar key found, generating a new one", "path", privateKeyPath)
		privateKeyBytes, _, err = generateKeyPair()
		if err != nil {
			return nil, err
		}
		// Write to a temp file and rename, so a crash can't leave a half-written key in place
		tempPath := privateKeyPath + ".tmp"
		if err = os.WriteFile(tempPath, privateKeyBytes, 0600); err != nil {
			return nil, err
		}
		if err = os.Rename(tempPath, privateKeyPath); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(privateKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("existing sidecar key %s can't be parsed: %w", privateKeyPath, err)
	}
	return signer.PublicKey(), nil
}

/**
 * Parses a file of public keys in the format of OpenSSH's authorized_keys file
 * Treats the "comment" as the username which that public key is valid for
 * Also parses key options to build per-user permissions (e.g. restrict-environment="development")
 * A line containing only a username is a sidecar principal, whose key is taken from (or generated into) sidecarKeys
 * (No errors are returned - instead any failures log and then exit.)
 */
func parseAuthorizedKeys(filePath string, sidecarKeys map[string]string) (map[string]ssh.PublicKey, map[string]ssh.Permissions) {
	keyMap, permissionsMap, err := loadAuthorizedKeys(filePath, sidecarKeys)
	if err != nil {
		slog.Error("Failed to load authorized_keys", slog.Any("error", err))
		os.Exit(6)
	}
	slog.Debug("parse authorized keys", "keyMap", keyMap)
	return keyMap, permissionsMap
}

func loadAuthorizedKeys(filePath string, sidecarKeys map[string]string) (map[string]ssh.PublicKey, map[string]ssh.Permissions, error) {
	keyMap := map[string]ssh.PublicKey{}
	permissionsMap := map[string]ssh.Permissions{}
	fileBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, err
	}
	fileLines := strings.Split(string(fileBytes), "\n")
	for _, line := range fileLines {
		if line == "" {
			continue
		}
		permissions := ssh.Permissions{}
		if fields := strings.Fields(line); len(fields) == 1 {
			keyPath, isSidecar := sidecarKeys[fields[0]]
			if !isSidecar {
				return nil, nil, fmt.Errorf("keyless line for %q, which isn't a sidecar principal", fields[0])
			}
			if keyMap[fields[0]], err = getCreateSidecarPublicKey(keyPath); err != nil {
				return nil, nil, err
			}
			permissionsMap[fields[0]] = permissions
			continue
		}
		parsedKey, user, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse key %q: %w", line, err)
		}
		keyMap[user] = parsedKey
		for _, option := range options {
			if strings.HasPrefix(option, "restrict-environment=") {
				allowedEnv := strings.TrimPrefix(option, "restrict-environment=")
				allowedEnv = strings.Trim(allowedEnv, "\"")
				permissions.Extensions = map[string]string{"allowed-environment": allowedEnv}
			}
		}
		permissionsMap[user] = permissions
	}
	for principal := range sidecarKeys {
		if keyMap[principal] == nil {
			return nil, nil, fmt.Errorf("no key for sidecar principal %q", principal)
		}
	}
	return keyMap, permissionsMap, nil
}
