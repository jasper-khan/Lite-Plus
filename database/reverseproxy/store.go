package reverseproxy

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/nuomiiiii/lite/database/dbcore"
	"github.com/nuomiiiii/lite/database/models"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	DeliveryPending     = "pending"
	DeliveryQueued      = "queued"
	DeliverySent        = "sent"
	DeliveryApplied     = "applied"
	DeliveryFailed      = "failed"
	DeliveryUnsupported = "unsupported"
)

func marshalJSON(v any, fallback string) string {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || string(raw) == "null" {
		return fallback
	}
	return string(raw)
}

func GetConfig(uuid string) (*models.ClientReverseProxyConfig, error) {
	uuid = strings.TrimSpace(uuid)
	if uuid == "" {
		return nil, nil
	}
	var row models.ClientReverseProxyConfig
	err := dbcore.GetReadDBInstance().Where("client = ?", uuid).Take(&row).Error
	if err == gorm.ErrRecordNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

func EnsureConfig(uuid string) (*models.ClientReverseProxyConfig, error) {
	return ensureConfigTx(dbcore.GetDBInstance(), uuid)
}

func ensureConfigTx(db *gorm.DB, uuid string) (*models.ClientReverseProxyConfig, error) {
	uuid = strings.TrimSpace(uuid)
	if uuid == "" {
		return nil, nil
	}
	var row models.ClientReverseProxyConfig
	if err := db.Where("client = ?", uuid).Take(&row).Error; err == nil {
		return &row, nil
	} else if err != gorm.ErrRecordNotFound {
		return nil, err
	}
	now := time.Now().UTC()
	fresh := models.ClientReverseProxyConfig{
		Client:           uuid,
		SitesJSON:        "[]",
		SiteStatusesJSON: "[]",
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&fresh).Error; err != nil {
		return nil, err
	}
	if err := db.Where("client = ?", uuid).Take(&row).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

func SaveConfig(uuid string, cfg v2.ReverseProxyConfig) (*models.ClientReverseProxyConfig, error) {
	return SaveConfigTx(dbcore.GetDBInstance(), uuid, cfg)
}

func SaveConfigTx(tx *gorm.DB, uuid string, cfg v2.ReverseProxyConfig) (*models.ClientReverseProxyConfig, error) {
	row, err := ensureConfigTx(tx, uuid)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, gorm.ErrPrimaryKeyRequired
	}
	now := time.Now().UTC()
	row.Revision++
	row.Enabled = cfg.Enabled
	row.Engine = cfg.Engine
	row.SitesJSON = marshalJSON(cfg.Sites, "[]")
	row.DeliveryStatus = DeliveryPending
	row.DeliveryError = ""
	row.UpdatedAt = now
	row.DeliveryUpdatedAt = &now
	err = tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(row).Error
	return row, err
}

func ConfigFromRow(row *models.ClientReverseProxyConfig) v2.ReverseProxyConfig {
	if row == nil {
		return v2.ReverseProxyConfig{Sites: []v2.ReverseProxySite{}}
	}
	cfg := v2.ReverseProxyConfig{
		Revision: row.Revision,
		Enabled:  row.Enabled,
		Engine:   row.Engine,
	}
	_ = json.Unmarshal([]byte(row.SitesJSON), &cfg.Sites)
	if cfg.Sites == nil {
		cfg.Sites = []v2.ReverseProxySite{}
	}
	return cfg
}

func MarkDelivery(uuid, status, msg string, applied uint64) error {
	now := time.Now().UTC()
	msg = strings.TrimSpace(msg)
	if len(msg) > 500 {
		msg = msg[:500]
	}
	updates := map[string]any{
		"delivery_status":     status,
		"delivery_error":      msg,
		"delivery_updated_at": now,
		"updated_at":          now,
	}
	if applied > 0 {
		updates["applied_revision"] = applied
	}
	return dbcore.GetDBInstance().Model(&models.ClientReverseProxyConfig{}).Where("client = ?", uuid).Updates(updates).Error
}

func SaveCapability(uuid string, cap v2.ReverseProxyCapability) error {
	if _, err := EnsureConfig(uuid); err != nil {
		return err
	}
	now := time.Now().UTC()
	return dbcore.GetDBInstance().Model(&models.ClientReverseProxyConfig{}).Where("client = ?", uuid).Updates(map[string]any{
		"capability_json": marshalJSON(cap, ""),
		"capability_at":   now,
		"updated_at":      now,
	}).Error
}

func CapabilityFromRow(row *models.ClientReverseProxyConfig) *v2.ReverseProxyCapability {
	if row == nil || strings.TrimSpace(row.CapabilityJSON) == "" {
		return nil
	}
	var cap v2.ReverseProxyCapability
	if json.Unmarshal([]byte(row.CapabilityJSON), &cap) != nil {
		return nil
	}
	return &cap
}

func SaveSiteStatuses(uuid string, statuses []v2.ReverseProxySiteStatus) error {
	if _, err := EnsureConfig(uuid); err != nil {
		return err
	}
	now := time.Now().UTC()
	return dbcore.GetDBInstance().Model(&models.ClientReverseProxyConfig{}).Where("client = ?", uuid).Updates(map[string]any{
		"site_statuses_json": marshalJSON(statuses, "[]"),
		"updated_at":         now,
	}).Error
}

func SiteStatusesFromRow(row *models.ClientReverseProxyConfig) []v2.ReverseProxySiteStatus {
	if row == nil || strings.TrimSpace(row.SiteStatusesJSON) == "" {
		return []v2.ReverseProxySiteStatus{}
	}
	var out []v2.ReverseProxySiteStatus
	if json.Unmarshal([]byte(row.SiteStatusesJSON), &out) != nil || out == nil {
		return []v2.ReverseProxySiteStatus{}
	}
	return out
}

func DueClientUUIDs() ([]string, error) {
	db := dbcore.GetReadDBInstance()
	if db == nil {
		return nil, nil
	}
	var ids []string
	err := db.Model(&models.ClientReverseProxyConfig{}).
		Where("revision > 0 AND (applied_revision < revision OR delivery_status IN ?)",
			[]string{DeliveryPending, DeliveryQueued, DeliverySent, DeliveryFailed, ""}).
		Pluck("client", &ids).Error
	return ids, err
}

func DeleteClient(uuid string) error {
	return dbcore.GetDBInstance().Where("client = ?", strings.TrimSpace(uuid)).Delete(&models.ClientReverseProxyConfig{}).Error
}
