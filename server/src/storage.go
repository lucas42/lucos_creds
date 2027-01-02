package main

import (
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"github.com/jmoiron/sqlx"
	"slices"
	"strings"
	_ "github.com/mattn/go-sqlite3"
)


/**
 * A struct for wrapping a database
 */
type Datastore struct {
	dataBlockCipher cipher.AEAD
	db *sqlx.DB
	loganne LoganneInterface
	knownScopes map[string]bool // nil = no vocabulary enforcement (used in tests)
}


// initDatastore opens (or creates) the SQLite database and returns a configured
// Datastore. knownScopes is the vocabulary to validate linked-credential scopes
// against; pass nil to skip vocabulary validation (e.g. in unit tests).
func initDatastore(datastorePath string, dataKeyPath string, loganne LoganneInterface, knownScopes map[string]bool) (Datastore) {
	dataBlockCipher := getCreateBlockCipher(dataKeyPath)

	db := sqlx.MustConnect("sqlite3", datastorePath+"?_busy_timeout=10000")
	db.SetMaxOpenConns(1) // Serialise all DB operations through a single connection to prevent SQLite concurrency issues
	datastore := Datastore{ dataBlockCipher, db, loganne, knownScopes }

	datastore.db.MustExec("PRAGMA foreign_keys = ON;")
	if !datastore.TableExists("credential") {
		slog.Info("Creating table `credential`")
		sqlStmt := `
		CREATE TABLE "credential" (
			"system" TEXT NOT NULL,
			"environment" TEXT NOT NULL,
			"key" TEXT NOT NULL,
			"encryptedvalue" BLOB,
			CONSTRAINT credential_unique UNIQUE (system, environment, key)
		);
		`
		datastore.db.MustExec(sqlStmt)
	}
	if !datastore.TableExists("linked_credential") {
		slog.Info("Creating table `linked_credential`")
		sqlStmt := `
		CREATE TABLE "linked_credential" (
			"clientsystem" TEXT NOT NULL,
			"clientenvironment" TEXT NOT NULL,
			"serversystem" TEXT NOT NULL,
			"serverenvironment" TEXT NOT NULL,
			"encryptedvalue" BLOB,
			"scope" TEXT,
			CONSTRAINT credential_unique UNIQUE (clientsystem, clientenvironment, serversystem)
		);
		`
		datastore.db.MustExec(sqlStmt)
	} else if !datastore.ColumnExists("linked_credential", "scope") {
		slog.Info("Migrating table `linked_credential`: adding scope column")
		datastore.db.MustExec(`ALTER TABLE linked_credential ADD COLUMN scope TEXT;`)
	}

	return datastore
}

func (store Datastore) TableExists(tablename string) (found bool) {
	err := store.db.Get(&found, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", tablename)
	if err != nil && err.Error() != "sql: no rows in result set" {
		panic(err)
	}
	return
}

func (store Datastore) ColumnExists(tablename string, columnname string) bool {
	var count int
	// tablename is always a literal constant from internal calls — safe to interpolate
	err := store.db.Get(&count, fmt.Sprintf("SELECT COUNT(*) FROM pragma_table_info('%s') WHERE name = ?", tablename), columnname)
	if err != nil {
		panic(err)
	}
	return count > 0
}

/**
 * Normalised Credentials represent how credentials are shown externally
 * But they not how they're stored in the database
 */
type NormalisedCredential struct {
	System            string `json:"system"`
	Environment       string `json:"environment"`
	Key               string `json:"key"`
	Type              string `json:"type,omitempty"`
	Value             string `json:"value,omitempty"`
	Scope             string `json:"scope,omitempty"`
	ServerEnvironment string `json:"server_environment,omitempty"`
}

/**
 * Represents how simple credentials are stored in the database
 * Note plain values are never stored
 */
type SimpleCredential struct {
	System         string `json:"system"`
	Environment    string `json:"environment"`
	Key            string `json:"key"`
	EncryptedValue []byte `json:"value_encrypted,omitempty"`
	PlainValue     string `json:"value_plain,omitempty"`
}

/**
 * Represents how API keys between systems are stored in the database
 * Note plain values are never stored
 */
type LinkedCredential struct {
	ClientSystem      string         `json:"client_system"`
	ClientEnvironment string         `json:"client_environment"`
	ServerSystem      string         `json:"server_system"`
	ServerEnvironment string         `json:"server_environment"`
	EncryptedValue    []byte         `json:"value_encrypted,omitempty"`
	PlainValue        string         `json:"value_plain,omitempty"`
	Scope             sql.NullString `db:"scope" json:"scope,omitempty"`
}

type SystemEnvironment struct {
	System      string `json:"system"`
	Environment string `json:"environment"`
}

type ValidationError struct {
    msg string
}
func (e *ValidationError) Error() string { return "Validation Error: "+e.msg }

func (credential *SimpleCredential) encrypt(dataBlockCipher cipher.AEAD) (err error) {
	nonce := make([]byte, dataBlockCipher.NonceSize())
	_, err = io.ReadFull(rand.Reader, nonce)
	if err != nil {
		return
	}
	credential.EncryptedValue = dataBlockCipher.Seal(nonce, nonce, []byte(credential.PlainValue), nil)
	credential.PlainValue = "" // Blank plaintext value so it doesn't accidentally appear in any logs etc after this point
	return
}

func (credential *SimpleCredential) decrypt(dataBlockCipher cipher.AEAD) (err error) {
	nonce := credential.EncryptedValue[:dataBlockCipher.NonceSize()]
	cipherText := credential.EncryptedValue[dataBlockCipher.NonceSize():]
	plainBytes, err := dataBlockCipher.Open(nil, nonce, cipherText, nil)
	credential.PlainValue = string(plainBytes)
	return
}

func (credential *LinkedCredential) decrypt(dataBlockCipher cipher.AEAD) (err error) {
	nonce := credential.EncryptedValue[:dataBlockCipher.NonceSize()]
	cipherText := credential.EncryptedValue[dataBlockCipher.NonceSize():]
	plainBytes, err := dataBlockCipher.Open(nil, nonce, cipherText, nil)
	credential.PlainValue = string(plainBytes)
	return
}

func (datastore Datastore) getAllCredentialsBySystemEnvironment(system string, environment string) (allCredentials map[string]string, err error) {
	normalisedCredentials, err := datastore.getNormalisedCredentialsBySystemEnvironment(system, environment)
	if err != nil {
		return
	}
	allCredentials = make(map[string]string)
	for _, credential := range normalisedCredentials {
		allCredentials[credential.Key] = credential.Value
	}
	return
}
func (datastore Datastore) getNormalisedCredentialsBySystemEnvironment(system string, environment string) (allCredentials map[string]NormalisedCredential, err error) {
	allCredentials = make(map[string]NormalisedCredential)

	// Fetchers are called in order, with later ones overriding any previous credential with a clashing key
	credentialFetchers := []func(string, string) ([]NormalisedCredential, error){
		datastore.getSimpleCredentialsBySystemEnvironment,
		datastore.getClientCredentialsBySystemEnvironment,
		datastore.getServerCredentialsBySystemEnvironment,
		datastore.getBuiltInCredentialsBySystemEnvironment,
	}

	for _, fetcher := range credentialFetchers {
		credentials, fetchErr := fetcher(system, environment)
		if fetchErr != nil {
			slog.Warn("Failed to get some Credentials", "system", system, "environment", environment, slog.Any("error", fetchErr))
			err = fetchErr
			allCredentials = make(map[string]NormalisedCredential) // Reset to empty to prevent returning partial results
			return
		}
		for _, credential := range credentials {
			allCredentials[credential.Key] = credential
		}
	}
	return
}
func (datastore Datastore) getSimpleCredentialsBySystemEnvironment(system string, environment string) (normalisedCredentials []NormalisedCredential, err error) {
	credentialList := []SimpleCredential{}
	err = datastore.db.Select(&credentialList, "SELECT * FROM credential WHERE system = $1 AND environment = $2 ORDER BY key", system, environment)
	if err != nil {
		slog.Warn("Failed to retrieve credentials from datastore", slog.Any("error", err))
		return
	}
	normalisedCredentials = []NormalisedCredential{}
	for _, credential := range credentialList {
		err := credential.decrypt(datastore.dataBlockCipher)
		if err != nil {
			slog.Warn("Failed to decrypt", "key", credential.Key, slog.Any("error", err))
		}
		cred_type := "simple"

		// Config credentials are stored as simple credentials and identified by belonging to a known list of keys
		// This approach allows these values to be updated automatically, but instructs the UI to hide the edit button.
		config_keys := []string{"PORT", "APP_ORIGIN"}
		if slices.Contains(config_keys, credential.Key) {
			cred_type = "config"
		}
		normalisedCredentials = append(normalisedCredentials, NormalisedCredential{
			Type: cred_type,
			System: credential.System,
			Environment: credential.Environment,
			Key: credential.Key,
			Value: credential.PlainValue,
		})
	}
	return
}
func (datastore Datastore) getClientCredentialsBySystemEnvironment(system string, environment string) (normalisedCredentials []NormalisedCredential, err error) {
	linkedClientCredentialList := []LinkedCredential{}
	err = datastore.db.Select(&linkedClientCredentialList, "SELECT * FROM linked_credential WHERE clientsystem = $1 AND clientenvironment = $2 ORDER BY serversystem", system, environment)
	if err != nil {
		slog.Warn("Failed to retrieve credentials from datastore", slog.Any("error", err))
		return
	}
	normalisedCredentials = []NormalisedCredential{}
	for _, clientCredential := range linkedClientCredentialList {
		err := clientCredential.decrypt(datastore.dataBlockCipher)
		if err != nil {
			slog.Warn("Failed to decrypt", "clientCredential", clientCredential, slog.Any("error", err))
		}
		key := strings.ToUpper("key_"+clientCredential.ServerSystem)
		normalisedCredentials = append(normalisedCredentials, NormalisedCredential{
			Type: "client",
			System: clientCredential.ClientSystem,
			Environment: clientCredential.ClientEnvironment,
			Key: key,
			Value: clientCredential.PlainValue,
			Scope: clientCredential.Scope.String, // empty string when NULL, omitted from JSON via omitempty
			ServerEnvironment: clientCredential.ServerEnvironment,
		})
	}
	return
}
func (datastore Datastore) getServerCredentialsBySystemEnvironment(system string, environment string) (normalisedCredentials []NormalisedCredential, err error) {
	linkedCredentialList := []LinkedCredential{}
	err = datastore.db.Select(&linkedCredentialList, "SELECT * FROM linked_credential WHERE serversystem = $1 AND serverenvironment = $2 ORDER BY clientsystem", system, environment)
	if err != nil {
		slog.Warn("Failed to retrieve credentials from datastore", slog.Any("error", err))
		return
	}
	plainValue := ""
	for _, credential := range linkedCredentialList {
		err := credential.decrypt(datastore.dataBlockCipher)
		if err != nil {
			slog.Warn("Failed to decrypt", "credential", credential, slog.Any("error", err))
		}
		if plainValue != "" {
			plainValue = plainValue + ";"
		}
		entry := fmt.Sprintf("%s:%s=%s", credential.ClientSystem, credential.ClientEnvironment, credential.PlainValue)
		if credential.Scope.Valid && credential.Scope.String != "" {
			entry += "|" + credential.Scope.String
		}
		plainValue += entry
	}
	normalisedCredentials = []NormalisedCredential{}
	if plainValue != "" {
		normalisedCredentials = append(normalisedCredentials, NormalisedCredential{
			Type: "server",
			System: system,
			Environment: environment,
			Key: "CLIENT_KEYS",
			Value: plainValue,
		})
	}
	return
}
func (datastore Datastore) getBuiltInCredentialsBySystemEnvironment(system string, environment string) (normalisedCredentials []NormalisedCredential, err error) {
	normalisedCredentials = []NormalisedCredential{}
	normalisedCredentials = append(normalisedCredentials, NormalisedCredential{
		Type: "built-in",
		System: system,
		Environment: environment,
		Key: "SYSTEM",
		Value: system,
	})
	normalisedCredentials = append(normalisedCredentials, NormalisedCredential{
		Type: "built-in",
		System: system,
		Environment: environment,
		Key: "ENVIRONMENT",
		Value: environment,
	})
	return
}

// System and environment names end up in CLIENT_KEYS, env var names and file paths, so are tightly restricted
var systemNamePattern = regexp.MustCompile(`^[a-z0-9_-]+$`)
var keyNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// Returns a ValidationError unless every system and environment name is well-formed.
// Only for writes: deletes must still work on anything already stored.
func validateSystemNames(names ...string) error {
	for _, name := range names {
		if !systemNamePattern.MatchString(name) {
			return &ValidationError{fmt.Sprintf("invalid system or environment name %q: only lowercase letters, numbers, underscores and hyphens are permitted", name)}
		}
	}
	return nil
}

// Returns a ValidationError if a value has control characters, other than newlines and tabs
func validateValue(value string) error {
	for _, ch := range value {
		if ch < 0x20 && ch != '\n' && ch != '\t' {
			return &ValidationError{fmt.Sprintf("value contains control character %U (check for Windows line endings)", ch)}
		}
	}
	return nil
}

// Converts a given key to a normalised uppercase and checks against formats which aren't allowed modification - returning a ValidationError if it matches
func normaliseCredentialKey(key string) (normalisedKey string, validationError error) {
	normalisedKey = strings.ToUpper(key) // Normalise all keys to only be uppercase
	if (normalisedKey == "CLIENT_KEYS" || normalisedKey == "ENVIRONMENT" || normalisedKey == "SYSTEM") {
		validationError = &ValidationError{normalisedKey+" is a reserved key"}
		return
	}
	if (strings.HasPrefix(normalisedKey, "KEY_")) {
		validationError = &ValidationError{"keys beginning KEY_ are reserved"}
		return
	}
	return
}

func (datastore Datastore) updateCredential(system string, environment string, key string, rawValue string) (err error) {
	if err = validateSystemNames(system, environment); err != nil {
		return
	}
	if !keyNamePattern.MatchString(key) {
		err = &ValidationError{fmt.Sprintf("invalid key %q: only letters, numbers, underscores and hyphens are permitted", key)}
		return
	}
	if err = validateValue(rawValue); err != nil {
		return
	}
	credential := SimpleCredential{}
	credential.System = system
	credential.Environment = environment
	credential.PlainValue = rawValue
	credential.Key, err = normaliseCredentialKey(key)
	if err != nil {
		return
	}
	err = credential.encrypt(datastore.dataBlockCipher)
	if err != nil {
		return
	}

	_, err = datastore.db.NamedExec("REPLACE INTO credential(system, environment, key, encryptedvalue) values(:system, :environment, :key, :encryptedvalue)", credential)
	if err != nil {
		return
	}
	slog.Info("Updated Credential", "credential", credential)
	datastore.loganne.postCredentialUpdated(credential.System, credential.Environment, credential.Key)
	return
}

func (datastore Datastore) updateLinkedCredential(client_system string, client_environment string, server_system string, server_environment string, scope string) (err error) {
	if err = validateSystemNames(client_system, client_environment, server_system, server_environment); err != nil {
		return
	}

	// 1. Character-class validation: alphanumeric, colons (resource:action), commas (lists),
	//    hyphens (kebab-case domain names, e.g. media-metadata:read).
	if scope != "" {
		for _, ch := range scope {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == ':' || ch == ',' || ch == '-') {
				err = &ValidationError{fmt.Sprintf("scope contains invalid character '%c': only alphanumeric characters, colons, commas and hyphens are permitted", ch)}
				return
			}
		}
	}

	// 2. Vocabulary validation: each scope in the comma-separated list must appear in
	//    the shared vocabulary (embedded from lucos_auth_scopes at build time).
	//    Skipped when knownScopes is nil — that allows test datastores to use
	//    arbitrary scope strings without needing fake vocabulary entries.
	if len(datastore.knownScopes) > 0 && scope != "" {
		for _, s := range strings.Split(scope, ",") {
			s = strings.TrimSpace(s)
			if !datastore.knownScopes[s] {
				err = &ValidationError{fmt.Sprintf("scope %q is not in the vocabulary", s)}
				return
			}
		}
	}

	// 3. Restrict which client environments can write to production.  Only the
	//    environments named here can; any other is limited to read-only scopes.
	//    See the linked credentials section of the README.
	if server_environment == "production" {
		switch client_environment {
		case "production":
		case "deploy":
			if scope == "" {
				err = &ValidationError{"a link from deploy to production must name at least one scope"}
				return
			}
		default:
			if !allScopesReadOnly(scope) {
				err = &ValidationError{"only read-only scopes (ending in :read) are permitted on a link to production from this environment"}
				return
			}
		}
	}

	credential := LinkedCredential{}
	credential.ClientSystem = client_system
	credential.ClientEnvironment = client_environment
	credential.ServerSystem = server_system
	credential.ServerEnvironment = server_environment
	credential.Scope = sql.NullString{String: scope, Valid: scope != ""}
	credential.EncryptedValue, err = generateNewEncryptedValue(datastore.dataBlockCipher)
	if err != nil {
		return
	}

	_, err = datastore.db.NamedExec("REPLACE INTO linked_credential(clientsystem, clientenvironment, serversystem, serverenvironment, encryptedvalue, scope) values(:clientsystem, :clientenvironment, :serversystem, :serverenvironment, :encryptedvalue, :scope)", credential)
	if err != nil {
		return
	}
	slog.Info("Updated Linked Credential", "credential", credential)
	// Scope is a per-client permission: surface it on the client credential event, not the server one
	datastore.loganne.postLinkedCredentialUpdated(credential.ClientSystem, credential.ClientEnvironment, strings.ToUpper("KEY_"+credential.ServerSystem), scope)
	datastore.loganne.postCredentialUpdated(credential.ServerSystem, credential.ServerEnvironment, strings.ToUpper("CLIENT_KEYS"))
	return
}

func (datastore Datastore) deleteLinkedCredential(client_system string, client_environment string, server_system string) (err error) {
	// Fetch the full credential first so we have serverenvironment for loganne notifications
	credential := LinkedCredential{}
	err = datastore.db.Get(&credential, "SELECT * FROM linked_credential WHERE clientsystem = $1 AND clientenvironment = $2 AND serversystem = $3", client_system, client_environment, server_system)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			slog.Info("Linked Credential not found, nothing to delete", "clientsystem", client_system, "clientenvironment", client_environment, "serversystem", server_system)
			err = nil
		}
		return
	}
	_, err = datastore.db.Exec("DELETE FROM linked_credential WHERE clientsystem = $1 AND clientenvironment = $2 AND serversystem = $3", client_system, client_environment, server_system)
	if err != nil {
		return
	}
	slog.Info("Deleted Linked Credential", "credential", credential)
	datastore.loganne.postCredentialDeleted(credential.ClientSystem, credential.ClientEnvironment, strings.ToUpper("KEY_"+credential.ServerSystem))
	datastore.loganne.postCredentialDeleted(credential.ServerSystem, credential.ServerEnvironment, strings.ToUpper("CLIENT_KEYS"))
	return
}

func (datastore Datastore) deleteCredential(system string, environment string, key string) (err error) {
	credential := SimpleCredential{}
	credential.System = system
	credential.Environment = environment
	credential.Key, err = normaliseCredentialKey(key)
	if err != nil {
		return
	}
	_, err = datastore.db.NamedExec("DELETE FROM credential WHERE system = :system AND environment = :environment AND key = :key", credential)
	if err != nil {
		return
	}
	slog.Info("Deleted Credential", "credential", credential)
	datastore.loganne.postCredentialDeleted(credential.System, credential.Environment, credential.Key)
	return
}

func (datastore Datastore) getAllSystemEnvironments() (systemEnvironmentList []SystemEnvironment, err error) {
	systemEnvironmentList =[]SystemEnvironment{}
	err = datastore.db.Select(&systemEnvironmentList, "SELECT DISTINCT system, environment FROM credential UNION SELECT clientsystem, clientenvironment FROM linked_credential UNION SELECT serversystem, serverenvironment FROM linked_credential ORDER BY system, environment")
	if err != nil {
		slog.Warn("Failed to retrieve systemEnvironments from datastore", slog.Any("error", err))
		return
	}
	return
}

func generateNewEncryptedValue(dataBlockCipher cipher.AEAD)(encryptedValue []byte, err error) {
	const characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
	length := 32
	bytes := make([]byte, length)
	_, err = rand.Read(bytes)
	if err != nil {
		return
	}
    for ii := 0; ii < length; ii++ {
        bytes[ii] = characters[int(bytes[ii])%len(characters)]
    }

	nonce := make([]byte, dataBlockCipher.NonceSize())
	_, err = io.ReadFull(rand.Reader, nonce)
	if err != nil {
		return
	}
	encryptedValue = dataBlockCipher.Seal(nonce, nonce, bytes, nil)
	return
}