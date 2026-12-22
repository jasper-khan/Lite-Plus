package clients

import (
	"testing"
	"time"

	"github.com/nuomiiiii/lite/database/models"
	"github.com/stretchr/testify/require"
)

func TestTokenUUIDCacheRejectsStaleGenerationAndHonorsTTL(t *testing.T) {
	db := newClientTestDB(t, "token-cache-gen")
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	require.NoError(t, db.Create(&models.Client{
		UUID:  "node-gen-1",
		Token: "tok-initial",
	}).Error)

	// Capture generation before simulated concurrent invalidation (e.g. token rotation / delete).
	staleGen := tokenUUIDCache.generation(db)
	invalidateClientListCache()
	tokenUUIDCache.set(db, staleGen, "tok-initial", "node-gen-1", now)
	_, ok := tokenUUIDCache.get(db, "tok-initial", now)
	require.False(t, ok, "stale generation set must not populate tokenUUIDCache")

	// Normal lookup populates cache and respects TTL.
	gotUUID, err := getClientUUIDByToken(db, "tok-initial", now)
	require.NoError(t, err)
	require.Equal(t, "node-gen-1", gotUUID)

	cachedUUID, ok := tokenUUIDCache.get(db, "tok-initial", now.Add(clientTokenCacheTTL-time.Second))
	require.True(t, ok)
	require.Equal(t, "node-gen-1", cachedUUID)

	_, ok = tokenUUIDCache.get(db, "tok-initial", now.Add(clientTokenCacheTTL))
	require.False(t, ok, "expired token cache entry must miss")
}

func TestApplyClientDisplayFieldsAndPersistInvalidatesListCache(t *testing.T) {
	db := newClientTestDB(t, "persist-display-invalidate")
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	resetDay := 1
	client := models.Client{
		UUID:                  "node-disp-1",
		Token:                 "tok-disp-1",
		TrafficResetDay:       &resetDay,
		TrafficResetAllowance: 1024,
		TrafficResetCycle:     "1999-01", // stale cycle triggers DB update
	}
	require.NoError(t, db.Create(&client).Error)

	staleBasicGen := basicInfoCache.generation(db)
	invalidateClientListCache()
	basicInfoCache.set(db, staleBasicGen, now, []models.Client{client})
	_, ok := basicInfoCache.get(db, now, clientListCacheTTL)
	require.False(t, ok, "stale generation set must not populate basicInfoCache")

	gen := basicInfoCache.generation(db)
	basicInfoCache.set(db, gen, now, []models.Client{client})
	_, ok = basicInfoCache.get(db, now, clientListCacheTTL)
	require.True(t, ok)

	require.NoError(t, applyClientDisplayFieldsAndPersist(db, []models.Client{client}, now))
	_, ok = basicInfoCache.get(db, now, clientListCacheTTL)
	require.False(t, ok, "basicInfoCache must be invalidated when traffic display fields persist")
}
