package models

import "time"

type ClientReverseProxyConfig struct {
	Client            string     `json:"-" gorm:"type:varchar(36);primaryKey"`
	Revision          uint64     `json:"revision" gorm:"not null;default:0"`
	Enabled           bool       `json:"enabled" gorm:"not null;default:false"`
	Engine            string     `json:"engine" gorm:"type:varchar(16);not null;default:''"`
	SitesJSON         string     `json:"-" gorm:"type:longtext;not null;default:'[]'"`
	DeliveryStatus    string     `json:"delivery_status" gorm:"type:varchar(16);not null;default:''"`
	DeliveryError     string     `json:"delivery_error" gorm:"type:varchar(512);not null;default:''"`
	AppliedRevision   uint64     `json:"applied_revision" gorm:"not null;default:0"`
	CapabilityJSON    string     `json:"-" gorm:"type:longtext;not null;default:''"`
	CapabilityAt      *time.Time `json:"capability_at,omitempty"`
	SiteStatusesJSON  string     `json:"-" gorm:"type:longtext;not null;default:'[]'"`
	DeliveryUpdatedAt *time.Time `json:"delivery_updated_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

func (ClientReverseProxyConfig) TableName() string { return "client_reverse_proxy_configs" }
