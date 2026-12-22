package accounts

import (
	"fmt"

	"github.com/nuomiiiii/lite/database/models"
	"gorm.io/gorm"
)

// Emergency password resets can run in a separate CLI process, so update the
// hash inside a transaction.
func forceResetPasswordWithDB(db *gorm.DB, username, hashed string) (string, error) {
	var ownerUUID string
	err := db.Transaction(func(tx *gorm.DB) error {
		var user models.User
		if err := tx.Where("username = ?", username).First(&user).Error; err != nil {
			return fmt.Errorf("无法找到用户名: %w", err)
		}
		ownerUUID = user.UUID
		return tx.Model(&user).Update("passwd", hashed).Error
	})
	return ownerUUID, err
}
