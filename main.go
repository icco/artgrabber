// Package main implements artgrabber, a Discord bot that polls a Dropbox
// folder for new images and posts them to a configured Discord channel.
package main

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/bwmarrin/discordgo"
	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox"
	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/auth"
	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/files"
	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/unrolled/secure"
	artgrabberdb "go.icco.me/artgrabber/db"
	"go.icco.me/gutil/logging"
	"go.icco.me/gutil/tracing"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormtracing "gorm.io/plugin/opentelemetry/tracing"
)

const service = "artgrabber"

var log = logging.Must(logging.NewLogger(service))

// discordMaxFileSize is Discord's upload limit for bots without Nitro.
const discordMaxFileSize = uint64(8 * 1024 * 1024)

// ImageFile is an image discovered in Dropbox; the table is "processed_files"
// for backwards compatibility.
type ImageFile struct {
	Path        string     `gorm:"primaryKey"`
	ContentHash *string    `gorm:"uniqueIndex"` // Dropbox content hash for dedup; NULL when unavailable
	Size        uint64     `gorm:"not null"`
	Modified    time.Time  `gorm:"not null"`
	ProcessedAt time.Time  `gorm:"not null;index"` // When first discovered
	DeliveredAt *time.Time `gorm:"index"`          // When sent to Discord; nil means not yet delivered
}

// TableName pins the legacy table name.
func (ImageFile) TableName() string {
	return "processed_files"
}

// sameContent reports whether f and other describe the same version of a file.
func (f *ImageFile) sameContent(other *ImageFile) bool {
	if (f.ContentHash == nil) != (other.ContentHash == nil) {
		return false
	}
	return (f.ContentHash == nil || *f.ContentHash == *other.ContentHash) &&
		f.Size == other.Size && f.Modified.Equal(other.Modified)
}

// MessageTracking pairs a Discord message ID + emoji index to a file path.
type MessageTracking struct {
	MessageID string    `gorm:"primaryKey;not null"`
	FilePath  string    `gorm:"not null"`
	FileIndex int       `gorm:"primaryKey;not null"`
	CreatedAt time.Time `gorm:"not null;index"`
}

var (
	discordToken        string
	channelID           string
	dropboxAppKey       string
	dropboxAppSecret    string
	dropboxRefreshToken string
	dropboxFolder       string
	wallpapersFolder    string
	pollInterval        time.Duration
	port                string
	dataDir             string
	databaseURL         string
	db                  *gorm.DB
	dropboxTokenSource  oauth2.TokenSource // For auto-refreshing tokens

	// Message tracking for voting
	messageTrackingTTL = 24 * time.Hour // Keep message tracking for 24 hours

	numberEmojis = []string{"1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟"}
	emojiToIndex = map[string]int{
		"1️⃣": 0, "2️⃣": 1, "3️⃣": 2, "4️⃣": 3, "5️⃣": 4,
		"6️⃣": 5, "7️⃣": 6, "8️⃣": 7, "9️⃣": 8, "🔟": 9,
	}
)

func main() {
	ctx, cancel := context.WithCancel(logging.NewContext(context.Background(), log))
	defer cancel()

	shutdown, err := tracing.Init(ctx, service)
	if err != nil {
		log.Fatalw("tracing init", zap.Error(err))
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := shutdown(shutdownCtx); err != nil {
			log.Warnw("tracing shutdown", zap.Error(err))
		}
	}()

	registry := prometheus.NewRegistry()
	exporter, err := otelprom.New(otelprom.WithRegisterer(registry))
	if err != nil {
		log.Fatalw("otel prometheus exporter", zap.Error(err))
	}
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter))
	otel.SetMeterProvider(mp)
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := mp.Shutdown(shutdownCtx); err != nil {
			log.Warnw("meter provider shutdown", zap.Error(err))
		}
	}()

	discordToken = os.Getenv("DISCORD_BOT_TOKEN")
	channelID = os.Getenv("DISCORD_CHANNEL_ID")
	dropboxAppKey = os.Getenv("DROPBOX_APP_KEY")
	dropboxAppSecret = os.Getenv("DROPBOX_APP_SECRET")
	dropboxRefreshToken = os.Getenv("DROPBOX_REFRESH_TOKEN")
	dropboxFolder = os.Getenv("DROPBOX_FOLDER")
	wallpapersFolder = os.Getenv("WALLPAPERS_FOLDER")
	dataDir = os.Getenv("DATA_DIR")
	databaseURL = os.Getenv("DATABASE_URL")
	port = os.Getenv("PORT")
	pollIntervalStr := os.Getenv("POLL_INTERVAL")

	if discordToken == "" {
		log.Fatalw("DISCORD_BOT_TOKEN environment variable is required")
	}
	if channelID == "" {
		log.Fatalw("DISCORD_CHANNEL_ID environment variable is required")
	}
	if dropboxAppKey == "" || dropboxAppSecret == "" || dropboxRefreshToken == "" {
		log.Fatalw("Dropbox OAuth credentials required: DROPBOX_APP_KEY, DROPBOX_APP_SECRET, and DROPBOX_REFRESH_TOKEN. Run 'go run cmd/oauth-setup/main.go' to set up.")
	}
	if databaseURL == "" {
		log.Fatalw("DATABASE_URL environment variable is required")
	}

	log.Infow("Using Dropbox OAuth2 refresh token authentication")
	initDropboxTokenSource(ctx)
	if dropboxFolder == "" {
		dropboxFolder = "/Photos/gallery-dl"
	}
	if wallpapersFolder == "" {
		wallpapersFolder = "/Photos/Wallpapers"
	}
	if dataDir == "" {
		dataDir = "/data"
	}
	if port == "" {
		port = "8080"
	}
	if pollIntervalStr == "" {
		pollInterval = 10 * time.Minute
	} else {
		var err error
		pollInterval, err = time.ParseDuration(pollIntervalStr)
		if err != nil {
			log.Fatalw("Invalid POLL_INTERVAL format", zap.Error(err))
		}
	}

	log.Infow("Starting ArtGrabber bot",
		"dropbox_folder", dropboxFolder,
		"wallpapers_folder", wallpapersFolder,
		"channel_id", channelID,
		"data_dir", dataDir,
		"port", port,
		"poll_interval", pollInterval,
	)

	db, err = initDB(databaseURL)
	if err != nil {
		log.Fatalw("Failed to initialize database", zap.Error(err))
	}
	if err := importSQLite(ctx, db, filepath.Join(dataDir, legacySQLiteFile)); err != nil {
		log.Fatalw("Failed to import legacy SQLite database", zap.Error(err))
	}
	defer func() {
		sqlDB, err := db.DB()
		if err != nil {
			log.Errorw("Error getting database instance", zap.Error(err))
			return
		}
		if err := sqlDB.Close(); err != nil {
			log.Errorw("Error closing database", zap.Error(err))
		}
	}()

	dg, err := discordgo.New("Bot " + discordToken)
	if err != nil {
		log.Fatalw("Error creating Discord session", zap.Error(err))
	}
	if dg.Client != nil {
		dg.Client.Transport = otelhttp.NewTransport(dg.Client.Transport)
	}

	dg.AddHandler(messageReactionAddHandler)

	if err := dg.Open(); err != nil {
		log.Fatalw("Error opening Discord connection", zap.Error(err))
	}
	defer func() {
		if err := dg.Close(); err != nil {
			log.Errorw("Error closing Discord connection", zap.Error(err))
		}
	}()

	log.Infow("Bot is now running. Polling Dropbox for new files...")

	go pollDropbox(ctx, dg)
	go deliverImagesPeriodically(ctx, dg)
	go cleanupOldMessageTracking(ctx)

	handler := router(dg, registry)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Infow("Starting HTTP server", "port", port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalw("HTTP server error", zap.Error(err))
		}
	}()

	sc := make(chan os.Signal, 1)
	signal.Notify(sc, syscall.SIGINT, syscall.SIGTERM, os.Interrupt)
	<-sc

	log.Infow("Shutting down gracefully...")

	cancel()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Errorw("HTTP server shutdown error", zap.Error(err))
	}

	log.Infow("Shutdown complete")
}

// initDropboxTokenSource initializes the OAuth2 token source for automatic token refresh.
func initDropboxTokenSource(ctx context.Context) {
	oauth2Config := &oauth2.Config{
		ClientID:     dropboxAppKey,
		ClientSecret: dropboxAppSecret,
		Endpoint:     dropbox.OAuthEndpoint(""),
	}

	tok := &oauth2.Token{
		RefreshToken: dropboxRefreshToken,
	}

	dropboxTokenSource = oauth2Config.TokenSource(ctx, tok)

	if _, err := dropboxTokenSource.Token(); err != nil {
		log.Fatalw("Failed to get access token from refresh token", zap.Error(err))
	}

	log.Infow("Successfully initialized Dropbox OAuth2 token source")
}

// createDropboxClient creates a Dropbox client using OAuth2 token source.
func createDropboxClient() files.Client {
	// Refresh for every request, including continuation pages in long scans.
	// A transient refresh failure is returned by the SDK, not fatal to the bot.
	config := dropbox.Config{
		TokenSource: dropboxTokenSource,
	}

	return files.New(config)
}

// initDB connects to Postgres at dsn and migrates the schema.
func initDB(dsn string) (*gorm.DB, error) {
	if dsn == "" {
		return nil, errors.New("database URL is required")
	}
	database, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: artgrabberdb.NewGormLogger(log.Desugar()),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	if err := database.Use(gormtracing.NewPlugin(gormtracing.WithoutMetrics())); err != nil {
		return nil, fmt.Errorf("failed to register tracing plugin: %w", err)
	}

	if err := database.AutoMigrate(&ImageFile{}, &MessageTracking{}); err != nil {
		if sqlDB, dbErr := database.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return nil, fmt.Errorf("failed to migrate database schema: %w", err)
	}

	log.Infow("Database initialized")
	return database, nil
}

// messageReactionAddHandler routes a vote reaction to the matching tracked file.
func messageReactionAddHandler(s *discordgo.Session, r *discordgo.MessageReactionAdd) {
	if r.UserID == s.State.User.ID {
		return
	}
	if r.ChannelID != channelID {
		return
	}

	index, validEmoji := emojiToIndex[r.Emoji.Name]
	if !validEmoji {
		return
	}

	selectedPath, err := getFilePathByMessageAndIndex(r.MessageID, index)
	if err != nil {
		log.Errorw("Failed to get file path from database",
			"message_id", r.MessageID,
			"index", index,
			zap.Error(err),
		)
		return
	}

	if selectedPath == "" {
		return
	}

	log.Infow("User voted for file",
		"message_id", r.MessageID,
		"user_id", r.UserID,
		"emoji", r.Emoji.Name,
		"index", index,
		"file_path", selectedPath,
	)

	destinationPath := filepath.Join(wallpapersFolder, filepath.Base(selectedPath))
	dbxClient := createDropboxClient()

	// Autorename avoids name collisions in the wallpapers folder.
	copyArg := files.NewRelocationArg(selectedPath, destinationPath)
	copyArg.Autorename = true
	copyResult, err := dbxClient.CopyV2(copyArg)
	if err != nil {
		log.Errorw("Failed to copy file in Dropbox",
			"source", selectedPath,
			"destination", destinationPath,
			zap.Error(err),
		)

		errorMsg := fmt.Sprintf("❌ Failed to copy `%s` to wallpapers folder: %v",
			filepath.Base(selectedPath), err)

		if _, sendErr := s.ChannelMessageSend(r.ChannelID, errorMsg); sendErr != nil {
			log.Errorw("Failed to send error message", zap.Error(sendErr))
		}
		return
	}

	finalPath := destinationPath
	if copyResult != nil && copyResult.Metadata != nil {
		if fileMetadata, ok := copyResult.Metadata.(*files.FileMetadata); ok {
			finalPath = fileMetadata.PathDisplay
		}
	}

	log.Infow("Successfully copied file to wallpapers",
		"source", selectedPath,
		"destination", finalPath,
	)

	userName := r.UserID
	user, err := s.User(r.UserID)
	if err == nil && user != nil {
		userName = user.Username
	}

	confirmMsg := fmt.Sprintf("✅ Copied `%s` to `%s` (voted by %s)",
		filepath.Base(selectedPath), wallpapersFolder, userName)

	if _, err = s.ChannelMessageSend(r.ChannelID, confirmMsg); err != nil {
		log.Errorw("Failed to send confirmation message", zap.Error(err))
	}
}

// cleanupOldMessageTracking periodically removes old entries from the message tracking database.
func cleanupOldMessageTracking(ctx context.Context) {
	l := logging.FromContext(ctx)
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			l.Infow("Stopping message tracking cleanup")
			return
		case <-ticker.C:
			cutoffTime := time.Now().Add(-messageTrackingTTL)
			result := db.WithContext(ctx).Where("created_at < ?", cutoffTime).Delete(&MessageTracking{})
			if result.Error != nil {
				l.Errorw("Failed to cleanup old message tracking entries", zap.Error(result.Error))
				continue
			}

			if result.RowsAffected > 0 {
				l.Infow("Cleaned up old message tracking entries",
					"removed_count", result.RowsAffected,
				)
			}
		}
	}
}

// pollDropbox continuously polls Dropbox for new files.
func pollDropbox(ctx context.Context, dg *discordgo.Session) {
	l := logging.FromContext(ctx)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	dbxClient := createDropboxClient()
	scanDropboxFolder(ctx, dbxClient, dg)

	for {
		select {
		case <-ctx.Done():
			l.Infow("Stopping Dropbox polling")
			return
		case <-ticker.C:
			dbxClient = createDropboxClient()
			scanDropboxFolder(ctx, dbxClient, dg)
		}
	}
}

// scanDropboxFolder lists the configured folder and persists new images.
func scanDropboxFolder(ctx context.Context, dbxClient files.Client, _ *discordgo.Session) {
	l := logging.FromContext(ctx)
	l.Debugw("Scanning Dropbox folder")

	listArg := files.NewListFolderArg(dropboxFolder)
	listArg.Recursive = true

	result, err := dbxClient.ListFolder(listArg)
	if err != nil {
		l.Errorw("Failed to list Dropbox folder", zap.Error(err))
		return
	}

	storeDiscoveredFiles(ctx, result.Entries)

	for result.HasMore {
		continueArg := files.NewListFolderContinueArg(result.Cursor)
		result, err = listFolderContinueWithRetry(ctx, dbxClient, continueArg)
		if err != nil {
			l.Errorw("Failed to continue listing Dropbox folder", zap.Error(err))
			return
		}
		storeDiscoveredFiles(ctx, result.Entries)
	}
}

// listFolderContinueRetryDelays is the backoff between ListFolderContinue
// attempts. Dropbox intermittently returns 5xx pages mid-scan.
var listFolderContinueRetryDelays = []time.Duration{5 * time.Second, 30 * time.Second}

// listFolderContinueWithRetry retries transient ListFolderContinue failures so
// a single Dropbox 5xx does not abort the whole scan.
func listFolderContinueWithRetry(ctx context.Context, dbxClient files.Client, arg *files.ListFolderContinueArg) (*files.ListFolderResult, error) {
	l := logging.FromContext(ctx)
	result, err := dbxClient.ListFolderContinue(arg)
	for _, delay := range listFolderContinueRetryDelays {
		if err == nil || !isTransientDropboxError(err) {
			return result, err
		}
		l.Warnw("Retrying Dropbox folder continuation", "delay", delay, zap.Error(err))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		result, err = dbxClient.ListFolderContinue(arg)
	}
	return result, err
}

// isTransientDropboxError reports whether err is a Dropbox 5xx, rate limit,
// or network failure that may succeed on retry.
func isTransientDropboxError(err error) bool {
	var serverErr auth.ServerError
	var rateLimitErr auth.RateLimitAPIError
	var netErr net.Error
	return errors.As(err, &serverErr) || errors.As(err, &rateLimitErr) || errors.As(err, &netErr)
}

// storeDiscoveredFiles stores discovered image files in the database.
func storeDiscoveredFiles(ctx context.Context, entries []files.IsMetadata) {
	l := logging.FromContext(ctx)
	now := time.Now()

	for _, entry := range entries {
		select {
		case <-ctx.Done():
			return
		default:
		}

		fileMetadata, ok := entry.(*files.FileMetadata)
		if !ok || !isImageFile(fileMetadata.Name) {
			continue
		}

		var contentHash *string
		if fileMetadata.ContentHash != "" {
			h := fileMetadata.ContentHash
			contentHash = &h
		}

		file := &ImageFile{
			Path:        fileMetadata.PathLower,
			ContentHash: contentHash,
			Size:        fileMetadata.Size,
			Modified:    time.Time(fileMetadata.ServerModified),
			ProcessedAt: now,
		}
		var existing ImageFile
		if result := db.WithContext(ctx).Where("path = ?", file.Path).Find(&existing); result.Error != nil {
			l.Errorw("Failed to find discovered file", "path", fileMetadata.PathDisplay, zap.Error(result.Error))
			continue
		}
		// Every scan lists the whole folder, so rewriting unchanged rows would update the entire table.
		if existing.Path != "" && existing.sameContent(file) {
			continue
		}

		if contentHash != nil {
			var duplicate ImageFile
			result := db.WithContext(ctx).
				Where("content_hash = ? AND path <> ?", *contentHash, file.Path).
				Limit(1).Find(&duplicate)
			if result.Error != nil {
				l.Errorw("Failed to find duplicate content", "path", fileMetadata.PathDisplay, zap.Error(result.Error))
				continue
			}
			if duplicate.Path != "" {
				l.Debugw("Skipping file with duplicate content hash", "path", fileMetadata.PathDisplay)
				continue
			}
		}

		if existing.Path != "" {
			result := db.WithContext(ctx).Model(&existing).Updates(map[string]any{
				"size": file.Size, "modified": file.Modified, "processed_at": file.ProcessedAt,
				"content_hash": file.ContentHash,
			})
			if result.Error != nil {
				l.Errorw("Failed to update discovered file", "path", fileMetadata.PathDisplay, zap.Error(result.Error))
			}
			continue
		}

		// A hash collision means the same bytes already live at another path.
		// DoNothing handles that race without emitting a database error; the
		// duplicate is intentionally ignored.
		result := db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(file)
		if result.Error != nil {
			l.Errorw("Failed to store discovered file", "path", fileMetadata.PathDisplay, zap.Error(result.Error))
		} else if result.RowsAffected == 0 {
			l.Debugw("Skipping file with duplicate content hash", "path", fileMetadata.PathDisplay)
		}
	}
}

// deliverImagesPeriodically delivers images every hour.
func deliverImagesPeriodically(ctx context.Context, dg *discordgo.Session) {
	l := logging.FromContext(ctx)
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	dbxClient := createDropboxClient()
	sendRandomImages(ctx, dbxClient, dg)

	for {
		select {
		case <-ctx.Done():
			l.Infow("Stopping periodic image delivery")
			return
		case <-ticker.C:
			dbxClient = createDropboxClient()
			sendRandomImages(ctx, dbxClient, dg)
		}
	}
}

// sendRandomImages queries the database for N random undelivered images and sends them.
func sendRandomImages(ctx context.Context, dbxClient files.Client, dg *discordgo.Session) {
	l := logging.FromContext(ctx)
	const maxBatchSize = 5

	undeliveredFiles, err := randomUndeliveredImages(ctx, maxBatchSize)

	if err != nil {
		l.Errorw("Failed to query random undelivered images", zap.Error(err))
		return
	}

	if len(undeliveredFiles) == 0 {
		l.Debugw("No undelivered images found")
		return
	}

	l.Infow("Found random undelivered images to send",
		"count", len(undeliveredFiles),
	)

	var batch []*files.FileMetadata
	for _, img := range undeliveredFiles {
		metadata, err := dbxClient.GetMetadata(&files.GetMetadataArg{
			Path: img.Path,
		})
		if err != nil {
			var metadataErr files.GetMetadataAPIError
			if errors.As(err, &metadataErr) && metadataErr.EndpointError != nil &&
				metadataErr.EndpointError.Tag == files.GetMetadataErrorPath &&
				metadataErr.EndpointError.Path != nil && metadataErr.EndpointError.Path.Tag == files.LookupErrorNotFound {
				l.Infow("Skipping file removed from Dropbox", "path", img.Path)
				if markErr := markAsDelivered(img.Path, time.Now()); markErr != nil {
					l.Errorw("Failed to skip removed file", "path", img.Path, zap.Error(markErr))
				}
				continue
			}
			l.Errorw("Failed to get file metadata from Dropbox, will retry",
				"path", img.Path,
				zap.Error(err),
			)
			continue
		}

		fileMetadata, ok := metadata.(*files.FileMetadata)
		if !ok {
			l.Warnw("Metadata is not a file", "path", img.Path)
			continue
		}

		batch = append(batch, fileMetadata)
	}

	if len(batch) > 0 {
		processBatch(ctx, batch, dbxClient, dg)
	}
}

// randomUndeliveredImages returns up to limit random undelivered images small
// enough to upload to Discord.
func randomUndeliveredImages(ctx context.Context, limit int) ([]ImageFile, error) {
	var images []ImageFile
	err := db.WithContext(ctx).Model(&ImageFile{}).
		Where("delivered_at IS NULL AND size <= ?", discordMaxFileSize).
		Order("RANDOM()").
		Limit(limit).
		Find(&images).Error
	return images, err
}

// processBatch processes a batch of files and uploads them in a single message.
func processBatch(ctx context.Context, batch []*files.FileMetadata, dbxClient files.Client, dg *discordgo.Session) {
	l := logging.FromContext(ctx)
	l.Infow("Processing batch of images",
		"batch_size", len(batch),
	)

	deliveredPaths, err := downloadAndUploadBatch(ctx, dbxClient, dg, batch)
	if err != nil {
		l.Errorw("Failed to process batch",
			"batch_size", len(batch),
			zap.Error(err),
		)
		return
	}

	now := time.Now()
	for _, path := range deliveredPaths {
		if err := markAsDelivered(path, now); err != nil {
			l.Errorw("Failed to mark file as delivered",
				"path", path,
				zap.Error(err),
			)
		}
	}
}

// isImageFile reports whether name has a recognized image extension.
func isImageFile(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	imageExtensions := []string{".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}
	return slices.Contains(imageExtensions, ext)
}

// markAsDelivered records the delivery time for a file by path.
func markAsDelivered(path string, deliveredAt time.Time) error {
	result := db.Model(&ImageFile{}).
		Where("path = ?", path).
		Updates(map[string]interface{}{
			"delivered_at": deliveredAt,
		})
	return result.Error
}

// storeMessageTracking persists per-file rows for a Discord message so reactions
// can be mapped back to the chosen file.
func storeMessageTracking(messageID string, filePaths []string) error {
	createdAt := time.Now()
	var trackingRecords []MessageTracking

	for i, filePath := range filePaths {
		trackingRecords = append(trackingRecords, MessageTracking{
			MessageID: messageID,
			FilePath:  filePath,
			FileIndex: i,
			CreatedAt: createdAt,
		})
	}

	result := db.Create(&trackingRecords)
	if result.Error != nil {
		return fmt.Errorf("failed to insert message tracking: %w", result.Error)
	}

	return nil
}

// getFilePathByMessageAndIndex returns the file path for a (messageID, index)
// pair, or "" if no match exists.
func getFilePathByMessageAndIndex(messageID string, index int) (string, error) {
	var tracking MessageTracking
	result := db.Where("message_id = ? AND file_index = ?", messageID, index).First(&tracking)
	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return "", nil
		}
		return "", fmt.Errorf("failed to query message tracking: %w", result.Error)
	}
	return tracking.FilePath, nil
}

// downloadAndUploadBatch downloads multiple files from Dropbox and uploads them in a single Discord message.
func downloadAndUploadBatch(ctx context.Context, dbxClient files.Client, dg *discordgo.Session, batch []*files.FileMetadata) ([]string, error) {
	l := logging.FromContext(ctx)

	cacheDir := filepath.Join(dataDir, "cache")
	if err := os.MkdirAll(cacheDir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create cache directory: %w", err)
	}

	var discordFiles []*discordgo.File
	var cacheFiles []string
	var paths []string
	var deliveredPaths []string
	var fileNames []string

	defer func() {
		for _, cacheFile := range cacheFiles {
			if removeErr := os.Remove(cacheFile); removeErr != nil {
				l.Errorw("Error removing cache file", "file", cacheFile, zap.Error(removeErr))
			}
		}
	}()

	for _, metadata := range batch {
		if metadata.Size > discordMaxFileSize {
			l.Warnw("Skipping file: exceeds Discord limit (8MB)",
				"path", metadata.PathDisplay,
				"size", metadata.Size,
			)
			continue
		}

		downloadArg := files.NewDownloadArg(metadata.PathLower)
		_, content, err := dbxClient.Download(downloadArg)
		if err != nil {
			l.Errorw("Failed to download from Dropbox",
				"path", metadata.PathDisplay,
				zap.Error(err),
			)
			continue
		}

		// Unique names prevent equal basenames in different Dropbox folders from
		// overwriting a file already queued for this Discord message.
		outFile, err := os.CreateTemp(cacheDir, "image-*")
		if err != nil {
			if closeErr := content.Close(); closeErr != nil {
				l.Errorw("Error closing Dropbox content stream", zap.Error(closeErr))
			}
			l.Errorw("Failed to create cache file",
				"path", metadata.PathDisplay,
				zap.Error(err),
			)
			continue
		}
		cacheFile := outFile.Name()
		cacheFiles = append(cacheFiles, cacheFile)

		if _, err := io.Copy(outFile, content); err != nil {
			if closeErr := content.Close(); closeErr != nil {
				l.Errorw("Error closing Dropbox content stream", zap.Error(closeErr))
			}
			if closeErr := outFile.Close(); closeErr != nil {
				l.Errorw("Error closing cache file", zap.Error(closeErr))
			}
			l.Errorw("Failed to write to cache file",
				"path", metadata.PathDisplay,
				zap.Error(err),
			)
			continue
		}

		if closeErr := content.Close(); closeErr != nil {
			l.Errorw("Error closing Dropbox content stream", zap.Error(closeErr))
		}
		if closeErr := outFile.Close(); closeErr != nil {
			l.Errorw("Error closing cache file", zap.Error(closeErr))
			continue
		}

		// #nosec G304 -- cacheFile was created by os.CreateTemp in our cache directory.
		cachedFile, err := os.Open(cacheFile)
		if err != nil {
			l.Errorw("Failed to open cached file",
				"path", metadata.PathDisplay,
				zap.Error(err),
			)
			continue
		}

		discordFiles = append(discordFiles, &discordgo.File{
			Name:   metadata.Name,
			Reader: cachedFile,
		})
		paths = append(paths, metadata.PathDisplay)
		deliveredPaths = append(deliveredPaths, metadata.PathLower)
		fileNames = append(fileNames, metadata.Name)

		l.Infow("Downloaded image for batch upload",
			"path", metadata.PathDisplay,
			"name", metadata.Name,
			"size", metadata.Size,
		)
	}

	if len(discordFiles) == 0 {
		return nil, fmt.Errorf("no files were successfully downloaded from batch")
	}

	defer func() {
		for _, df := range discordFiles {
			if closer, ok := df.Reader.(io.Closer); ok {
				if closeErr := closer.Close(); closeErr != nil {
					l.Errorw("Error closing file reader", zap.Error(closeErr))
				}
			}
		}
	}()

	// Use emoji numbers for voting (1️⃣ through 🔟).
	var messageLines []string
	for i, path := range paths {
		if i < len(numberEmojis) {
			messageLines = append(messageLines, fmt.Sprintf("%s %s", numberEmojis[i], path))
		} else {
			messageLines = append(messageLines, path)
		}
	}
	messageContent := strings.Join(messageLines, "\n")

	msg, err := dg.ChannelMessageSendComplex(channelID, &discordgo.MessageSend{
		Content: messageContent,
		Files:   discordFiles,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to send files to Discord: %w", err)
	}

	if err := storeMessageTracking(msg.ID, paths); err != nil {
		l.Errorw("Failed to store message tracking in database",
			"message_id", msg.ID,
			zap.Error(err),
		)
	}

	for i := 0; i < len(paths) && i < len(numberEmojis); i++ {
		if reactErr := dg.MessageReactionAdd(channelID, msg.ID, numberEmojis[i]); reactErr != nil {
			l.Errorw("Failed to add reaction",
				"emoji", numberEmojis[i],
				zap.Error(reactErr),
			)
		}
	}

	l.Infow("Successfully uploaded batch to Discord",
		"file_count", len(discordFiles),
		"files", fileNames,
		"message_id", msg.ID,
	)

	return deliveredPaths, nil
}

// formatBytes renders n as a human-readable size string.
func formatBytes(bytes uint64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := uint64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// routeTag stamps the chi route pattern onto otelhttp metric labels.
func routeTag(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		labeler, ok := otelhttp.LabelerFromContext(r.Context())
		if !ok {
			return
		}
		if pattern := chi.RouteContext(r.Context()).RoutePattern(); pattern != "" {
			labeler.Add(semconv.HTTPRoute(pattern))
		}
	})
}

// csp allows the status page's inline styles and nothing else.
const csp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func router(dg *discordgo.Session, registry *prometheus.Registry) http.Handler {
	r := chi.NewRouter()
	r.Use(logging.Middleware(log.Desugar()))
	r.Use(secure.New(secure.Options{ContentSecurityPolicy: csp}).Handler)
	r.Use(routeTag)

	r.Get("/", homepageHandler)
	r.Get("/health", healthCheckHandler)
	r.Get("/ready", readyCheckHandler(dg))
	r.Method(http.MethodGet, "/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))

	return otelhttp.NewHandler(r, service,
		otelhttp.WithFilter(func(req *http.Request) bool {
			return req.URL.Path != "/metrics" && req.URL.Path != "/health" && req.URL.Path != "/ready"
		}),
	)
}

// homepageHandler displays the homepage with last image stats.
func homepageHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := logging.FromContext(ctx)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	var lastDeliveredFile ImageFile
	var totalCount, deliveredCount, pendingCount int64
	var totalSize uint64
	var oldestFile, newestFile ImageFile

	err := db.WithContext(ctx).Where("delivered_at IS NOT NULL").Order("delivered_at DESC").First(&lastDeliveredFile).Error
	hasLastDelivered := err == nil

	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		l.Errorw("Error querying last delivered file", zap.Error(err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = db.WithContext(ctx).Model(&ImageFile{}).Count(&totalCount).Error
	if err != nil {
		l.Errorw("Error querying total count", zap.Error(err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = db.WithContext(ctx).Model(&ImageFile{}).Where("delivered_at IS NOT NULL").Count(&deliveredCount).Error
	if err != nil {
		l.Errorw("Error querying delivered count", zap.Error(err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = db.WithContext(ctx).Model(&ImageFile{}).Where("delivered_at IS NULL").Count(&pendingCount).Error
	if err != nil {
		l.Errorw("Error querying pending count", zap.Error(err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = db.WithContext(ctx).Model(&ImageFile{}).Select("COALESCE(SUM(size), 0)").Scan(&totalSize).Error
	if err != nil {
		l.Errorw("Error querying total size", zap.Error(err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	err = db.WithContext(ctx).Order("modified ASC").First(&oldestFile).Error
	hasOldest := err == nil
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		l.Errorw("Error querying oldest file", zap.Error(err))
	}

	err = db.WithContext(ctx).Order("modified DESC").First(&newestFile).Error
	hasNewest := err == nil
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		l.Errorw("Error querying newest file", zap.Error(err))
	}

	// Format the time
	var timeStr string
	var relativeTime string
	if hasLastDelivered && lastDeliveredFile.DeliveredAt != nil {
		timeStr = lastDeliveredFile.DeliveredAt.Format("2006-01-02 15:04:05 MST")

		// Calculate relative time
		duration := time.Since(*lastDeliveredFile.DeliveredAt)
		switch {
		case duration < time.Minute:
			relativeTime = "just now"
		case duration < time.Hour:
			minutes := int(duration.Minutes())
			if minutes == 1 {
				relativeTime = "1 minute ago"
			} else {
				relativeTime = fmt.Sprintf("%d minutes ago", minutes)
			}
		case duration < 24*time.Hour:
			hours := int(duration.Hours())
			if hours == 1 {
				relativeTime = "1 hour ago"
			} else {
				relativeTime = fmt.Sprintf("%d hours ago", hours)
			}
		default:
			days := int(duration.Hours() / 24)
			if days == 1 {
				relativeTime = "1 day ago"
			} else {
				relativeTime = fmt.Sprintf("%d days ago", days)
			}
		}
	} else {
		timeStr = "Never"
		relativeTime = "No images processed yet"
	}

	// Get filename from path and HTML-escape it to prevent stored XSS.
	// The path originates from Dropbox file metadata stored in the local DB;
	// a maliciously-named file (e.g. `<script>…</script>.jpg`) would otherwise
	// inject arbitrary HTML/JS into this page.
	var filename string
	if hasLastDelivered {
		filename = html.EscapeString(filepath.Base(lastDeliveredFile.Path))
	}

	// Format date range
	var dateRangeStr string
	if hasOldest && hasNewest {
		dateRangeStr = fmt.Sprintf("%s to %s",
			oldestFile.Modified.Format("Jan 2006"),
			newestFile.Modified.Format("Jan 2006"))
	} else {
		dateRangeStr = "N/A"
	}

	htmlContent := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ArtGrabber Status</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background: #f5f5f5;
        }
        .container {
            background: white;
            border-radius: 8px;
            padding: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            margin-top: 0;
        }
        .stat {
            margin: 20px 0;
            padding: 15px;
            background: #f9f9f9;
            border-radius: 4px;
            border-left: 4px solid #5865F2;
        }
        .stat.pending {
            border-left-color: #FFA500;
        }
        .label {
            font-weight: 600;
            color: #666;
            font-size: 14px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .value {
            font-size: 24px;
            color: #333;
            margin-top: 5px;
        }
        .relative-time {
            color: #666;
            font-size: 16px;
            margin-top: 5px;
        }
        .filename {
            color: #5865F2;
            font-family: monospace;
            font-size: 14px;
            margin-top: 5px;
            word-break: break-all;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        .stats-grid .stat {
            margin: 0;
        }
        .stat-small .value {
            font-size: 20px;
        }
        .subtext {
            color: #888;
            font-size: 13px;
            margin-top: 3px;
        }
        .footer {
            margin-top: 30px;
            text-align: center;
            color: #999;
            font-size: 14px;
        }
        .footer a {
            color: #5865F2;
            text-decoration: none;
        }
        .footer a:hover {
            text-decoration: underline;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🎨 ArtGrabber Status</h1>

        <div class="stat">
            <div class="label">Last Image Delivered</div>
            <div class="value">%s</div>
            <div class="relative-time">%s</div>
            %s
        </div>

        <div class="stats-grid">
            <div class="stat stat-small">
                <div class="label">Total Discovered</div>
                <div class="value">%d</div>
                <div class="subtext">images indexed</div>
            </div>
            <div class="stat stat-small">
                <div class="label">Delivered</div>
                <div class="value">%d</div>
                <div class="subtext">sent to Discord</div>
            </div>
            <div class="stat stat-small pending">
                <div class="label">Pending</div>
                <div class="value">%d</div>
                <div class="subtext">awaiting delivery</div>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat stat-small">
                <div class="label">Total Size</div>
                <div class="value">%s</div>
                <div class="subtext">across all images</div>
            </div>
            <div class="stat stat-small">
                <div class="label">Date Range</div>
                <div class="value" style="font-size: 18px;">%s</div>
                <div class="subtext">file modified dates</div>
            </div>
        </div>

        <div class="footer">
            Polling every %s • <a href="/health">Health</a> • <a href="/ready">Ready</a>
        </div>
    </div>
</body>
</html>`, timeStr, relativeTime, func() string {
		if filename != "" {
			return fmt.Sprintf(`<div class="filename">%s</div>`, filename)
		}
		return ""
	}(), totalCount, deliveredCount, pendingCount, formatBytes(totalSize), dateRangeStr, pollInterval)

	if _, err := w.Write([]byte(htmlContent)); err != nil {
		l.Errorw("Error writing homepage response", zap.Error(err))
	}
}

// healthCheckHandler returns a simple health check.
func healthCheckHandler(w http.ResponseWriter, r *http.Request) {
	l := logging.FromContext(r.Context())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(`{"status":"ok"}`)); err != nil {
		l.Errorw("Error writing health check response", zap.Error(err))
	}
}

// readyCheckHandler returns readiness status including Discord connection.
func readyCheckHandler(dg *discordgo.Session) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		l := logging.FromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")

		if dg == nil || !dg.DataReady {
			w.WriteHeader(http.StatusServiceUnavailable)
			if _, err := w.Write([]byte(`{"status":"not_ready","discord":"disconnected"}`)); err != nil {
				l.Errorw("Error writing ready check response", zap.Error(err))
			}
			return
		}

		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(`{"status":"ready","discord":"connected"}`)); err != nil {
			l.Errorw("Error writing ready check response", zap.Error(err))
		}
	}
}
