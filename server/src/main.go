package main
import (
	"log/slog"
	"os"
)


func main() {

	// Check for DEBUG environment variable to drop the log level to Debug
	if os.Getenv("DEBUG") != "" {
		// Can be replaced with `slog.SetLogLoggerLevel(slog.LevelDebug)` in golang 1.22
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}

	port := os.Getenv("PORT")
	if port == "" {
		slog.Error("Environment variable `PORT` not set")
		os.Exit(2)
	}

	knownScopes := loadKnownScopes()
	if len(knownScopes) == 0 {
		slog.Error("Scope vocabulary is empty — refusing to start with disabled validation")
		os.Exit(1)
	}
	slog.Info("Loaded scope vocabulary", "count", len(knownScopes))

	datastore := initDatastore("/var/lib/creds_store/creds.sqlite", "/var/lib/creds_store/data_key", nil, knownScopes)
	datastore.loganne = newLoganne(datastore, os.Getenv("ENVIRONMENT"), os.Getenv("APP_ORIGIN"))

	authorizedKeys, userPermissions := parseAuthorizedKeys("authorized_keys", sidecarKeyPaths)
	done, _, err := startSftpServer(
		port,
		getCreateSshSigner("/var/lib/creds_store/server_key"),
		datastore,
		authorizedKeys,
		userPermissions,
	)
	if err != nil {
		slog.Error("Failed to start server", slog.Any("error", err))
		os.Exit(3)
	}
	<- done()
}
