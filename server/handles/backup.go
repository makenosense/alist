package handles

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/alist-org/alist/v3/internal/conf"
	"github.com/alist-org/alist/v3/internal/db"
	"github.com/alist-org/alist/v3/internal/model"
	"github.com/alist-org/alist/v3/internal/op"
	"github.com/alist-org/alist/v3/server/common"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const maxBackupRequestSize = 64 << 20

// BackupUser includes the credentials and authentication material deliberately
// omitted from the regular user API response.
type BackupUser struct {
	ID         uint        `json:"id"`
	Username   string      `json:"username"`
	PwdHash    *string     `json:"pwd_hash"`
	PwdTS      *int64      `json:"pwd_ts"`
	Salt       *string     `json:"salt"`
	Password   string      `json:"password"`
	BasePath   string      `json:"base_path"`
	Role       model.Roles `json:"role"`
	Disabled   bool        `json:"disabled"`
	Permission int32       `json:"permission"`
	OtpSecret  *string     `json:"otp_secret"`
	SsoID      string      `json:"sso_id"`
	Authn      *string     `json:"authn"`
}

type BackupRole struct {
	ID               uint                    `json:"id"`
	Name             string                  `json:"name"`
	Description      string                  `json:"description"`
	Default          bool                    `json:"default"`
	PermissionScopes []model.PermissionEntry `json:"permission_scopes"`
	RawPermission    *string                 `json:"raw_permission"`
}

// BackupData intentionally excludes shares, sessions, task_items, search_nodes,
// obj_files, and ssh_public_keys. Those datasets are not part of the JSON
// backup/restore contract.
type BackupData struct {
	Encrypted         string                   `json:"encrypted"`
	Settings          []model.SettingItem      `json:"settings"`
	Users             []BackupUser             `json:"users"`
	Storages          []model.Storage          `json:"storages"`
	Metas             []model.Meta             `json:"metas"`
	Labels            []model.Label            `json:"labels"`
	LabelFileBindings []model.LabelFileBinding `json:"label_file_bindings"`
	Roles             []BackupRole             `json:"roles"`
}

type RestoreBackupRequest struct {
	Data     BackupData `json:"data"`
	Override bool       `json:"override"`
}

type RestoreBackupResult struct {
	RestoredUsers int      `json:"restored_users"`
	Warnings      []string `json:"warnings,omitempty"`
}

func ExportBackup(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var data BackupData
	err := db.GetDb().Transaction(func(tx *gorm.DB) error {
		var users []model.User
		if err := tx.Order("id ASC").Find(&users).Error; err != nil {
			return err
		}
		data.Users = make([]BackupUser, 0, len(users))
		for _, user := range users {
			pwdHash, pwdTS := user.PwdHash, user.PwdTS
			salt, otpSecret, authn := user.Salt, user.OtpSecret, user.Authn
			data.Users = append(data.Users, BackupUser{
				ID: user.ID, Username: user.Username, PwdHash: &pwdHash,
				PwdTS: &pwdTS, Salt: &salt, Password: user.Password,
				BasePath: user.BasePath, Role: user.Role, Disabled: user.Disabled,
				Permission: user.Permission, OtpSecret: &otpSecret,
				SsoID: user.SsoID, Authn: &authn,
			})
		}

		if err := tx.Order("key ASC").Find(&data.Settings).Error; err != nil {
			return err
		}
		if err := tx.Order("id ASC").Find(&data.Storages).Error; err != nil {
			return err
		}
		if err := tx.Order("id ASC").Find(&data.Metas).Error; err != nil {
			return err
		}
		if err := tx.Order("id ASC").Find(&data.Labels).Error; err != nil {
			return err
		}
		if err := tx.Order("id ASC").Find(&data.LabelFileBindings).Error; err != nil {
			return err
		}
		var roles []model.Role
		if err := tx.Order("id ASC").Find(&roles).Error; err != nil {
			return err
		}
		data.Roles = make([]BackupRole, 0, len(roles))
		for _, role := range roles {
			rawPermission := role.RawPermission
			data.Roles = append(data.Roles, BackupRole{
				ID: role.ID, Name: role.Name, Description: role.Description,
				Default: role.Default, PermissionScopes: role.PermissionScopes,
				RawPermission: &rawPermission,
			})
		}
		return nil
	})
	if err != nil {
		common.ErrorResp(c, err, http.StatusInternalServerError, true)
		return
	}
	common.SuccessResp(c, data)
}

func RestoreBackup(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBackupRequestSize)
	var req RestoreBackupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		common.ErrorResp(c, err, http.StatusBadRequest)
		return
	}

	result := RestoreBackupResult{}
	err := db.GetDb().Transaction(func(tx *gorm.DB) error {
		// Roles must be present before importing users that refer to their IDs.
		roles := make([]model.Role, 0, len(req.Data.Roles))
		for _, backupRole := range req.Data.Roles {
			raw := ""
			if backupRole.RawPermission != nil {
				raw = *backupRole.RawPermission
			} else if len(backupRole.PermissionScopes) > 0 {
				encoded, err := json.Marshal(backupRole.PermissionScopes)
				if err != nil {
					return err
				}
				raw = string(encoded)
			}
			role := model.Role{
				ID: backupRole.ID, Name: backupRole.Name,
				Description: backupRole.Description, Default: backupRole.Default,
				RawPermission:    raw,
				PermissionScopes: backupRole.PermissionScopes,
			}
			// Role.BeforeSave derives RawPermission from PermissionScopes and
			// would erase a valid raw value when the scopes list is empty.
			if len(role.PermissionScopes) == 0 && role.RawPermission != "" {
				if err := json.Unmarshal([]byte(role.RawPermission), &role.PermissionScopes); err != nil {
					return fmt.Errorf("decode role %d permissions: %w", role.ID, err)
				}
			}
			roles = append(roles, role)
		}
		if err := backupUpsert(tx.Session(&gorm.Session{SkipHooks: true}), &roles, req.Override, "id"); err != nil {
			return fmt.Errorf("restore roles: %w", err)
		}

		users := make([]model.User, 0, len(req.Data.Users))
		userIDMap := make(map[uint]uint, len(req.Data.Users))
		for _, backupUser := range req.Data.Users {
			var existing model.User
			err := tx.Where("username = ?", backupUser.Username).First(&existing).Error
			hasExisting := err == nil
			if err != nil && err != gorm.ErrRecordNotFound {
				return err
			}
			if !hasExisting {
				err = tx.First(&existing, backupUser.ID).Error
				hasExisting = err == nil
				if err != nil && err != gorm.ErrRecordNotFound {
					return err
				}
			}
			if hasExisting {
				userIDMap[backupUser.ID] = existing.ID
			} else {
				userIDMap[backupUser.ID] = backupUser.ID
			}
			if hasExisting && !req.Override {
				continue
			}
			user := model.User{
				ID: backupUser.ID, Username: backupUser.Username,
				Password: backupUser.Password, BasePath: backupUser.BasePath,
				Role: backupUser.Role, Disabled: backupUser.Disabled,
				Permission: backupUser.Permission, SsoID: backupUser.SsoID,
			}
			if hasExisting {
				// Preserve the destination ID when the same username has a
				// different ID in the backup.
				user.ID = existing.ID
			}
			if backupUser.PwdHash != nil {
				user.PwdHash = *backupUser.PwdHash
			} else if hasExisting {
				user.PwdHash = existing.PwdHash
			}
			if backupUser.PwdTS != nil {
				user.PwdTS = *backupUser.PwdTS
			} else if hasExisting {
				user.PwdTS = existing.PwdTS
			}
			if backupUser.Salt != nil {
				user.Salt = *backupUser.Salt
			} else if hasExisting {
				user.Salt = existing.Salt
			}
			if backupUser.OtpSecret != nil {
				user.OtpSecret = *backupUser.OtpSecret
			} else if hasExisting {
				user.OtpSecret = existing.OtpSecret
			}
			if backupUser.Authn != nil {
				user.Authn = *backupUser.Authn
			} else if hasExisting {
				user.Authn = existing.Authn
			}
			if !hasExisting && (backupUser.PwdHash == nil || backupUser.Salt == nil) {
				if backupUser.Password != "" {
					user.SetPassword(backupUser.Password)
					user.Password = ""
				} else {
					result.Warnings = append(result.Warnings,
						"one or more legacy backup users lacked password hashes; reset those passwords after restore")
				}
			}
			users = append(users, user)
		}
		if err := backupUpsert(tx, &users, req.Override, "id"); err != nil {
			return fmt.Errorf("restore users: %w", err)
		}
		result.RestoredUsers = len(users)

		if err := backupUpsert(tx, &req.Data.Settings, req.Override, "key"); err != nil {
			return fmt.Errorf("restore settings: %w", err)
		}
		if err := backupUpsert(tx, &req.Data.Storages, req.Override, "id"); err != nil {
			return fmt.Errorf("restore storages: %w", err)
		}
		if err := backupUpsert(tx, &req.Data.Metas, req.Override, "id"); err != nil {
			return fmt.Errorf("restore metas: %w", err)
		}
		if err := backupUpsert(tx, &req.Data.Labels, req.Override, "id"); err != nil {
			return fmt.Errorf("restore labels: %w", err)
		}
		for i := range req.Data.LabelFileBindings {
			if userID, ok := userIDMap[req.Data.LabelFileBindings[i].UserId]; ok {
				req.Data.LabelFileBindings[i].UserId = userID
			}
		}
		if err := backupUpsert(tx, &req.Data.LabelFileBindings, req.Override, "id"); err != nil {
			return fmt.Errorf("restore label file bindings: %w", err)
		}
		return resetBackupSequences(tx)
	})
	if err != nil {
		common.ErrorResp(c, err, http.StatusBadRequest, true)
		return
	}

	op.ClearUserCache()
	op.ClearRoleCache()
	op.SettingCacheUpdate()
	if len(req.Data.Storages) > 0 {
		result.Warnings = append(result.Warnings,
			"storage records were restored; restart AList to apply all storage configuration changes")
	}
	result.Warnings = restoreBackupWarningSet(result.Warnings)
	common.SuccessResp(c, result)
}

func backupUpsert[T any](tx *gorm.DB, rows *[]T, override bool, conflictColumn string) error {
	if len(*rows) == 0 {
		return nil
	}
	conflict := clause.OnConflict{Columns: []clause.Column{{Name: conflictColumn}}}
	if override {
		conflict.UpdateAll = true
	} else {
		conflict.DoNothing = true
	}
	return tx.Clauses(conflict).Create(rows).Error
}

func resetBackupSequences(tx *gorm.DB) error {
	if conf.Conf.Database.Type != "postgres" {
		return nil
	}
	tables, err := backupSequenceTables(tx)
	if err != nil {
		return err
	}
	for _, tableName := range tables {
		var maxID uint64
		if err := tx.Table(tableName).Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; err != nil {
			return err
		}
		if maxID == 0 {
			continue
		}
		if err := tx.Exec("SELECT setval(pg_get_serial_sequence(?, 'id'), ?, true)", tableName, maxID).Error; err != nil {
			return err
		}
	}
	return nil
}

func backupSequenceTables(tx *gorm.DB) ([]string, error) {
	models := []interface{}{
		new(model.User), new(model.Role), new(model.Storage),
		new(model.Meta), new(model.Label), new(model.LabelFileBinding),
	}
	tables := make([]string, 0, len(models))
	for _, value := range models {
		stmt := &gorm.Statement{DB: tx}
		if err := stmt.Parse(value); err != nil {
			return nil, err
		}
		tables = append(tables, stmt.Table)
	}
	return tables, nil
}

func restoreBackupWarningSet(warnings []string) []string {
	seen := make(map[string]struct{}, len(warnings))
	out := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		key := strings.TrimSpace(warning)
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}
