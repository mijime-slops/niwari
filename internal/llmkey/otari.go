package llmkey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/store"
)

// Otari provisions one Otari user, budget and API key per Niwari user
// through the Otari management API. The master key never leaves the gateway.
type Otari struct {
	baseURL       string
	masterKey     string
	tenant        string
	budgetUSD     float64
	budgetReset   string
	allowedModels []string
	signinEmail   string
	signinPass    string
	db            *store.DB
	cipher        *auth.Cipher
	log           *slog.Logger
	client        *http.Client

	mu sync.Mutex
}

// provisionedScopes is the scope set every minted key carries. usage:read
// lets a user's own key answer GET /api/v1/key/budget, which the gateway
// uses to show each user their remaining budget on the home page.
var provisionedScopes = []string{"inference:run", "usage:read"}

// NewOtari builds a provisioner from the gateway configuration.
func NewOtari(cfg config.Config, db *store.DB, cipher *auth.Cipher, logger *slog.Logger) *Otari {
	return &Otari{
		baseURL:       cfg.EffectiveOtariAdminURL(),
		masterKey:     cfg.OtariMasterKey,
		tenant:        cfg.OtariTenant,
		budgetUSD:     cfg.LLMUserBudgetUSD,
		budgetReset:   cfg.LLMUserBudgetReset,
		allowedModels: cfg.OtariAllowedModels,
		signinEmail:   cfg.OtariSigninEmail,
		signinPass:    cfg.OtariSigninPass,
		db:            db,
		cipher:        cipher,
		log:           logger,
		client:        &http.Client{Timeout: 20 * time.Second},
	}
}

// DashboardCredential returns the credential the gateway uses for an invisible
// operator sign-in: the operator account when configured (a deployment claimed
// through the setup link only accepts it), else the master key (only before the
// deployment is claimed).
func (o *Otari) DashboardCredential() map[string]any {
	if o.signinEmail != "" && o.signinPass != "" {
		return map[string]any{"email": o.signinEmail, "password": o.signinPass}
	}
	if o.masterKey != "" {
		return map[string]any{"master_key": o.masterKey}
	}
	return nil
}

func (o *Otari) remoteUserID(userID string) string { return o.tenant + "-" + userID }
func (o *Otari) budgetID(userID string) string     { return o.remoteUserID(userID) + "-budget" }

// KeyForUser returns the user's credential, minting it on first use.
func (o *Otari) KeyForUser(ctx context.Context, userID string) (string, error) {
	user, err := o.db.GetUser(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("get user for LLM key: %w", err)
	}
	if secret, ok := o.cachedKey(ctx, userID); ok {
		return secret, nil
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	if secret, ok := o.cachedKey(ctx, userID); ok {
		return secret, nil
	}
	record, err := o.provision(ctx, user)
	if err != nil {
		return "", err
	}
	secret, err := o.cipher.Decrypt(record.SecretEnc)
	if err != nil {
		return "", fmt.Errorf("decrypt user LLM key: %w", err)
	}
	return secret, nil
}

// cachedKey returns a usable stored key. A disabled key whose Niwari user is
// active again is re-enabled lazily, so a missed admin hook does not strand
// the account.
func (o *Otari) cachedKey(ctx context.Context, userID string) (string, bool) {
	record, ok := o.loadCachedKeyRecord(ctx, userID)
	if !ok {
		return "", false
	}
	record = o.reconcileCachedKeyRecord(ctx, userID, record)
	if record.SecretEnc == "" {
		return "", false
	}
	secret, err := o.cipher.Decrypt(record.SecretEnc)
	if err != nil {
		o.log.Warn("decrypt user LLM key failed; re-issuing", "user", userID, "error", err)
		return "", false
	}
	return secret, true
}

func (o *Otari) loadCachedKeyRecord(ctx context.Context, userID string) (store.UserLLMKey, bool) {
	record, err := o.db.GetUserLLMKey(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return record, false
	}
	if err != nil {
		o.log.Warn("read user LLM key failed", "user", userID, "error", err)
		return record, false
	}
	if record.State == "disabled" {
		user, userErr := o.db.GetUser(ctx, userID)
		if userErr != nil || user.Status == auth.StatusDisabled {
			return record, false
		}
		if err := o.EnableUser(ctx, userID); err != nil {
			o.log.Warn("re-enable user LLM key failed", "user", userID, "error", err)
			return record, false
		}
	}
	return record, true
}

func (o *Otari) reconcileCachedKeyRecord(ctx context.Context, userID string, record store.UserLLMKey) store.UserLLMKey {
	if budgetUSD, err := o.effectiveBudgetUSD(ctx, userID); err != nil {
		o.log.Warn("read user LLM budget failed", "user", userID, "error", err)
	} else if !o.budgetMatches(record, budgetUSD) {
		updated, budgetErr := o.syncBudget(ctx, record, budgetUSD)
		if budgetErr != nil {
			o.log.Warn("sync user LLM budget failed", "user", userID, "error", budgetErr)
		} else {
			record = updated
		}
	}
	if !o.modelsMatch(record) {
		updated, modelsErr := o.syncModels(ctx, record)
		if modelsErr != nil {
			o.log.Warn("sync user LLM model allow-list failed", "user", userID, "error", modelsErr)
		} else {
			record = updated
		}
	}
	if !o.scopesMatch(record) {
		updated, scopesErr := o.syncScopes(ctx, record)
		if scopesErr != nil {
			o.log.Warn("sync user LLM key scopes failed", "user", userID, "error", scopesErr)
		} else {
			record = updated
		}
	}
	return record
}

func (o *Otari) provision(ctx context.Context, user store.User) (store.UserLLMKey, error) {
	remoteUser := o.remoteUserID(user.ID)
	budgetUSD, err := o.effectiveBudgetUSD(ctx, user.ID)
	if err != nil {
		return store.UserLLMKey{}, err
	}
	budgetID := ""
	if budgetUSD > 0 {
		budgetID = o.budgetID(user.ID)
		if err := o.ensureBudget(ctx, budgetID, user.Username, budgetUSD); err != nil {
			return store.UserLLMKey{}, err
		}
	}
	if err := o.ensureRemoteUser(ctx, remoteUser, user, budgetID); err != nil {
		return store.UserLLMKey{}, err
	}

	minted, err := o.ensureProvisionedKey(ctx, remoteUser, user)
	if err != nil {
		return store.UserLLMKey{}, err
	}
	if minted.Key == "" {
		return store.UserLLMKey{}, fmt.Errorf("otari returned an empty API key")
	}
	if len(o.allowedModels) > 0 {
		if err := o.applyAllowedModels(ctx, remoteUser, minted.ID); err != nil {
			return store.UserLLMKey{}, err
		}
	}
	encrypted, err := o.cipher.Encrypt(minted.Key)
	if err != nil {
		return store.UserLLMKey{}, fmt.Errorf("encrypt user LLM key: %w", err)
	}
	record := store.UserLLMKey{
		UserID:        user.ID,
		RemoteUserID:  remoteUser,
		RemoteKeyID:   minted.ID,
		SecretEnc:     encrypted,
		KeyPrefix:     minted.KeyPrefix,
		BudgetID:      budgetID,
		BudgetUSD:     budgetUSD,
		BudgetReset:   o.budgetReset,
		AllowedModels: strings.Join(o.allowedModels, ","),
		Scopes:        strings.Join(provisionedScopes, ","),
		State:         "ready",
		CreatedAt:     time.Now().Unix(),
	}
	if err := o.db.SaveUserLLMKey(ctx, record); err != nil {
		return store.UserLLMKey{}, err
	}
	o.log.Info("minted per-user LLM key", "user", user.ID, "key_id", minted.ID, "prefix", minted.KeyPrefix)
	return record, nil
}

func (o *Otari) ensureProvisionedKey(ctx context.Context, remoteUser string, user store.User) (keyResponse, error) {
	keyID, active, found, err := o.findKey(ctx, user.ID)
	if err != nil {
		return keyResponse{}, err
	}
	switch {
	case found && active:
		return o.rotateKey(ctx, keyID)
	case found:
		return o.rotateOrReplaceKey(ctx, keyID, remoteUser, user)
	default:
		return o.createKey(ctx, remoteUser, user)
	}
}

func (o *Otari) rotateOrReplaceKey(ctx context.Context, keyID, remoteUser string, user store.User) (keyResponse, error) {
	var minted keyResponse
	var err error
	if err = o.setKeyActive(ctx, keyID, true); err == nil {
		minted, err = o.rotateKey(ctx, keyID)
	}
	if err != nil {
		// The stored key cannot be recovered; replace it rather than
		// leaving the user without a credential.
		_ = o.deleteKey(ctx, keyID)
		return o.createKey(ctx, remoteUser, user)
	}
	return minted, nil
}

// effectiveBudgetUSD resolves the user's LLM spend ceiling: a per-user
// override from the admin UI when one is set, otherwise the gateway default.
func (o *Otari) effectiveBudgetUSD(ctx context.Context, userID string) (float64, error) {
	budget, ok, err := o.db.GetUserLLMBudget(ctx, userID)
	if err != nil {
		return 0, fmt.Errorf("get user LLM budget: %w", err)
	}
	if ok {
		return budget, nil
	}
	return o.budgetUSD, nil
}

// budgetMatches reports whether the stored record already reflects the
// user's effective budget.
func (o *Otari) budgetMatches(record store.UserLLMKey, budgetUSD float64) bool {
	if budgetUSD <= 0 {
		return record.BudgetID == "" && record.BudgetUSD == 0 && record.BudgetReset == o.budgetReset
	}
	return record.BudgetID == o.budgetID(record.UserID) &&
		record.BudgetUSD == budgetUSD &&
		record.BudgetReset == o.budgetReset
}

// syncBudget applies a budget changed in the gateway configuration or admin UI
// without rotating the API key. A failure leaves the old ceiling in place.
func (o *Otari) syncBudget(ctx context.Context, record store.UserLLMKey, budgetUSD float64) (store.UserLLMKey, error) {
	user, err := o.db.GetUser(ctx, record.UserID)
	if err != nil {
		return record, err
	}
	budgetID := ""
	if budgetUSD > 0 {
		budgetID = o.budgetID(record.UserID)
		if err := o.ensureBudget(ctx, budgetID, user.Username, budgetUSD); err != nil {
			return record, err
		}
	}
	if err := o.ensureRemoteUser(ctx, record.RemoteUserID, user, budgetID); err != nil {
		return record, err
	}
	record.BudgetID = budgetID
	record.BudgetUSD = budgetUSD
	record.BudgetReset = o.budgetReset
	if err := o.db.SaveUserLLMKey(ctx, record); err != nil {
		return record, err
	}
	o.log.Info("synced per-user LLM budget", "user", record.UserID, "budget_usd", budgetUSD, "reset", o.budgetReset)
	return record, nil
}

// SyncBudget pushes the user's current effective budget to Otari immediately
// after an admin changes it. Users without a provisioned key have nothing to
// sync; their first provisioning uses the new value.
func (o *Otari) SyncBudget(ctx context.Context, userID string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	record, err := o.db.GetUserLLMKey(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	budgetUSD, err := o.effectiveBudgetUSD(ctx, userID)
	if err != nil {
		return err
	}
	if o.budgetMatches(record, budgetUSD) {
		return nil
	}
	_, err = o.syncBudget(ctx, record, budgetUSD)
	return err
}

// modelsMatch reports whether the stored record already reflects the
// configured model allow-list. The remote state is deliberately not compared:
// Otari normalizes catalog-id entries into instance:model selectors, so a
// text comparison against the raw configuration would never converge.
func (o *Otari) modelsMatch(record store.UserLLMKey) bool {
	return record.AllowedModels == strings.Join(o.allowedModels, ",")
}

// syncModels applies a model allow-list changed in the gateway configuration
// without rotating the API key. A failure leaves the old list in place; the
// next access retries.
func (o *Otari) syncModels(ctx context.Context, record store.UserLLMKey) (store.UserLLMKey, error) {
	if err := o.applyAllowedModels(ctx, record.RemoteUserID, record.RemoteKeyID); err != nil {
		return record, err
	}
	record.AllowedModels = strings.Join(o.allowedModels, ",")
	if err := o.db.SaveUserLLMKey(ctx, record); err != nil {
		return record, err
	}
	o.log.Info("synced per-user LLM model allow-list", "user", record.UserID, "models", len(o.allowedModels))
	return record, nil
}

// scopesMatch reports whether the stored record already carries the scope set
// Niwari provisions. Keys minted by older releases hold less and are patched
// without rotating their secret.
func (o *Otari) scopesMatch(record store.UserLLMKey) bool {
	return record.Scopes == strings.Join(provisionedScopes, ",")
}

// syncScopes applies a changed scope set to the already minted key. Otari
// replaces a key's scopes wholesale, so the full list is always sent.
func (o *Otari) syncScopes(ctx context.Context, record store.UserLLMKey) (store.UserLLMKey, error) {
	if _, err := o.do(ctx, http.MethodPatch, "/keys/"+url.PathEscape(record.RemoteKeyID),
		map[string]any{"scopes": provisionedScopes}, nil); err != nil {
		return record, err
	}
	record.Scopes = strings.Join(provisionedScopes, ",")
	if err := o.db.SaveUserLLMKey(ctx, record); err != nil {
		return record, err
	}
	o.log.Info("synced per-user LLM key scopes", "user", record.UserID, "key_id", record.RemoteKeyID)
	return record, nil
}

// KeyBudget reports what the user's own key may still spend this period. It
// answers through the user's key itself (GET /api/v1/key/budget), so the
// figures are exactly what Otari enforces for that user.
func (o *Otari) KeyBudget(ctx context.Context, userID string) (KeyBudget, error) {
	secret, err := o.KeyForUser(ctx, userID)
	if err != nil {
		return KeyBudget{}, err
	}
	var payload struct {
		BudgetsEnforced bool    `json:"budgets_enforced"`
		RemainingUSD    float64 `json:"remaining_usd"`
		Limits          []struct {
			Scope        string  `json:"scope"`
			LimitUSD     float64 `json:"limit_usd"`
			UsedUSD      float64 `json:"used_usd"`
			RemainingUSD float64 `json:"remaining_usd"`
			ResetsAt     string  `json:"resets_at"`
		} `json:"limits"`
	}
	if _, err := o.doWithKey(ctx, http.MethodGet, "/key/budget", secret, nil, &payload); err != nil {
		return KeyBudget{}, err
	}
	budget := KeyBudget{Enforced: payload.BudgetsEnforced, RemainingUSD: payload.RemainingUSD}
	for _, limit := range payload.Limits {
		entry := BudgetLimit{
			Scope:        limit.Scope,
			LimitUSD:     limit.LimitUSD,
			UsedUSD:      limit.UsedUSD,
			RemainingUSD: limit.RemainingUSD,
		}
		if limit.ResetsAt != "" {
			if parsed, err := time.Parse(time.RFC3339, limit.ResetsAt); err == nil {
				entry.ResetsAt = parsed
			}
		}
		budget.Limits = append(budget.Limits, entry)
	}
	return budget, nil
}

func (o *Otari) do(ctx context.Context, method, path string, body, out any) (int, error) {
	return o.request(ctx, method, path, o.masterKey, body, out, true, true)
}

// request performs an authenticated Otari call. The master-key path sets a
// JSON content type and surfaces response body details on errors, while
// user-key calls keep the legacy lighter behavior.
func (o *Otari) request(ctx context.Context, method, path, key string, body, out any, setContentType, withDetail bool) (int, error) {
	reader, err := encodeOtariRequestBody(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, o.baseURL+path, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")
	if setContentType && body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("otari %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	payload, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return resp.StatusCode, fmt.Errorf("read otari response: %w", readErr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out != nil && len(payload) > 0 {
			if err := json.Unmarshal(payload, out); err != nil {
				return resp.StatusCode, fmt.Errorf("decode otari response: %w", err)
			}
		}
		return resp.StatusCode, nil
	}
	if !withDetail {
		return resp.StatusCode, fmt.Errorf("otari %s %s: %s", method, path, resp.Status)
	}
	return resp.StatusCode, otariResponseError(method, path, resp.Status, payload)
}

func encodeOtariRequestBody(body any) (io.Reader, error) {
	if body == nil {
		return nil, nil
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("encode otari request: %w", err)
	}
	return bytes.NewReader(payload), nil
}

func otariResponseError(method, path, status string, payload []byte) error {
	detail := strings.TrimSpace(string(payload))
	if len(detail) > 512 {
		detail = detail[:512]
	}
	if detail == "" {
		return fmt.Errorf("otari %s %s: %s", method, path, status)
	}
	return fmt.Errorf("otari %s %s: %s: %s", method, path, status, detail)
}

// doWithKey performs an Otari request authenticated with a user's API key
// rather than the master key.
func (o *Otari) doWithKey(ctx context.Context, method, path, key string, body, out any) (int, error) {
	return o.request(ctx, method, path, key, body, out, false, false)
}

// (the ceiling new keys inherit) and onto one key. The remote state is never
// compared first: Otari normalizes catalog-id entries into instance:model
// selectors, so Niwari treats its own configuration as the source of truth
// applyAllowedModels pushes the configured model list onto the remote user
// (the ceiling new keys inherit) and onto one key. The remote state is never
// compared first: Otari normalizes catalog-id entries into instance:model
// selectors, so Niwari treats its own configuration as the source of truth
// and re-applies it on every provisioning pass. An empty list is sent as null
// to explicitly clear a previously applied restriction; provisioning skips the
// call entirely when nothing was ever configured.
func (o *Otari) applyAllowedModels(ctx context.Context, remoteUser, keyID string) error {
	var models any
	if len(o.allowedModels) > 0 {
		models = o.allowedModels
	}
	body := map[string]any{"allowed_models": models}
	if _, err := o.do(ctx, http.MethodPatch, "/users/"+url.PathEscape(remoteUser), body, nil); err != nil {
		return err
	}
	if _, err := o.do(ctx, http.MethodPatch, "/keys/"+url.PathEscape(keyID), body, nil); err != nil {
		return err
	}
	return nil
}

// DisableUser switches the Otari key off. It is idempotent.
func (o *Otari) DisableUser(ctx context.Context, userID string) error {
	return o.setUserEnabled(ctx, userID, false, "disabled")
}

// EnableUser switches the Otari key back on.
func (o *Otari) EnableUser(ctx context.Context, userID string) error {
	return o.setUserEnabled(ctx, userID, true, "ready")
}

func (o *Otari) setUserEnabled(ctx context.Context, userID string, active bool, state string) error {
	record, err := o.db.GetUserLLMKey(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := o.setKeyActive(ctx, record.RemoteKeyID, active); err != nil {
		return err
	}
	return o.db.SetUserLLMKeyState(ctx, userID, state)
}

// DeleteUser revokes the key and removes the remote user and budget. Remote
// deletes tolerate an already-missing object, and the local credential row is
// kept when any remote step fails so the deletion can be retried safely.
func (o *Otari) DeleteUser(ctx context.Context, userID string) error {
	record, err := o.db.GetUserLLMKey(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	// A retry after a partial cleanup sees the key already gone; deleteRemote
	// treats 404 as success for exactly that reason.
	if err := o.deleteRemote(ctx, "/keys/"+url.PathEscape(record.RemoteKeyID)); err != nil {
		errs = append(errs, err)
	}
	if err := o.deleteRemote(ctx, "/users/"+url.PathEscape(record.RemoteUserID)); err != nil {
		errs = append(errs, err)
	}
	if record.BudgetID != "" {
		if err := o.deleteRemote(ctx, "/budgets/"+url.PathEscape(record.BudgetID)); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := o.db.DeleteUserLLMKey(ctx, userID); err != nil {
		return err
	}
	return nil
}

func (o *Otari) ensureBudget(ctx context.Context, budgetID, username string, budgetUSD float64) error {
	body := map[string]any{
		"name":            "niwari " + username,
		"max_budget":      budgetUSD,
		"reset_alignment": o.budgetReset,
	}
	_, err := o.do(ctx, http.MethodPut, "/budgets/"+url.PathEscape(budgetID), body, nil)
	return err
}

type otariUser struct {
	UserID   string  `json:"user_id"`
	BudgetID *string `json:"budget_id"`
	Blocked  bool    `json:"blocked"`
}

func (o *Otari) ensureRemoteUser(ctx context.Context, remoteUser string, user store.User, budgetID string) error {
	var existing otariUser
	status, err := o.do(ctx, http.MethodGet, "/users/"+url.PathEscape(remoteUser), nil, &existing)
	if err == nil {
		current := ""
		if existing.BudgetID != nil {
			current = *existing.BudgetID
		}
		if current == budgetID {
			return nil
		}
		var value any
		if budgetID != "" {
			value = budgetID
		}
		_, err = o.do(ctx, http.MethodPatch, "/users/"+url.PathEscape(remoteUser),
			map[string]any{"budget_id": value}, nil)
		return err
	}
	if status != http.StatusNotFound {
		return err
	}
	body := map[string]any{
		"user_id":  remoteUser,
		"alias":    user.Username,
		"metadata": o.metadata(user.ID),
	}
	if budgetID != "" {
		body["budget_id"] = budgetID
	}
	status, err = o.do(ctx, http.MethodPost, "/users", body, nil)
	if err == nil {
		return nil
	}
	// Another process may have created the user between the GET and POST.
	if status != http.StatusConflict {
		return err
	}
	if budgetID != "" {
		_, err = o.do(ctx, http.MethodPatch, "/users/"+url.PathEscape(remoteUser),
			map[string]any{"budget_id": budgetID}, nil)
	}
	return err
}

type keyInfo struct {
	ID       string         `json:"id"`
	IsActive bool           `json:"is_active"`
	Metadata map[string]any `json:"metadata"`
}

type keyResponse struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	KeyPrefix string `json:"key_prefix"`
}

func (o *Otari) metadata(userID string) map[string]any {
	return map[string]any{
		"niwari_user_id": userID,
		"niwari_tenant":  o.tenant,
	}
}

func (o *Otari) findKey(ctx context.Context, userID string) (string, bool, bool, error) {
	for skip := 0; ; skip += 1000 {
		var keys []keyInfo
		path := fmt.Sprintf("/keys?skip=%d&limit=1000", skip)
		if _, err := o.do(ctx, http.MethodGet, path, nil, &keys); err != nil {
			return "", false, false, err
		}
		for _, key := range keys {
			if value, ok := key.Metadata["niwari_user_id"].(string); ok && value == userID {
				return key.ID, key.IsActive, true, nil
			}
		}
		if len(keys) < 1000 {
			return "", false, false, nil
		}
	}
}

func (o *Otari) createKey(ctx context.Context, remoteUser string, user store.User) (keyResponse, error) {
	body := map[string]any{
		"user_id":  remoteUser,
		"key_name": "niwari/" + user.Username,
		"scopes":   provisionedScopes,
		"metadata": o.metadata(user.ID),
	}
	var minted keyResponse
	_, err := o.do(ctx, http.MethodPost, "/keys", body, &minted)
	return minted, err
}

func (o *Otari) rotateKey(ctx context.Context, keyID string) (keyResponse, error) {
	var minted keyResponse
	_, err := o.do(ctx, http.MethodPost, "/keys/"+url.PathEscape(keyID)+"/rotate", nil, &minted)
	return minted, err
}

func (o *Otari) setKeyActive(ctx context.Context, keyID string, active bool) error {
	_, err := o.do(ctx, http.MethodPatch, "/keys/"+url.PathEscape(keyID),
		map[string]any{"is_active": active}, nil)
	return err
}

func (o *Otari) deleteKey(ctx context.Context, keyID string) error {
	_, err := o.do(ctx, http.MethodDelete, "/keys/"+url.PathEscape(keyID), nil, nil)
	return err
}

func (o *Otari) deleteRemote(ctx context.Context, path string) error {
	status, err := o.do(ctx, http.MethodDelete, path, nil, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return err
}
