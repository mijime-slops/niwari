package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

// transferMaxSize caps one uploaded file. It is a variable rather than a
// constant only so tests can exercise the cap without shipping 100MB
// bodies; production never changes it.
var transferMaxSize int64 = 100 << 20

// transferNameMax is the longest accepted file name: ext4 and most
// container filesystems cap a single name at 255 bytes, and rejecting at
// the edge beats surfacing the filesystem's ENAMETOOLONG as a 502.
const transferNameMax = 255

// transferRoute wraps the state-changing transfer handlers with the
// gateway's session middleware, the operation's permission and a header-only
// CSRF check. The plain requireCSRF helper probes FormValue first, which would
// consume the raw request body a multipart client sent and silently turn the
// upload into an empty file; this route therefore accepts only the
// X-CSRF-Token header, and never reads the body before the handler does.
func (s *Server) transferRoute(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		if !sessionCan(session, permission) {
			s.log.Warn("permission denied", "user", session.User.Username, "user_id", session.UserID, "permission", permission, "method", r.Method, "path", r.URL.Path, "remote", s.clientIP(r))
			writeJSONError(w, http.StatusForbidden, s.tr(r, "error.permission_denied"))
			return
		}
		if !s.csrfHeaderOK(r, session) {
			s.log.Warn("csrf validation failed", "user", session.User.Username, "user_id", session.UserID, "method", r.Method, "path", r.URL.Path, "remote", s.clientIP(r), "has_csrf", r.Header.Get("X-CSRF-Token") != "")
			_ = s.audit(r.Context(), session.UserID, "csrf_reject", r.URL.Path, "", "")
			writeJSONError(w, http.StatusForbidden, s.tr(r, "error.csrf_invalid"))
			return
		}
		next(w, r)
	})
}

// validTransferName accepts a single path segment fit for the transfer
// directory: not empty, not "." or "..", no separators (slash or
// backslash), no control characters, valid UTF-8 and at most
// transferNameMax bytes. Names are the only caller-controlled part of a
// container path, so everything the runtime receives has already passed
// this check and can neither escape the directory nor corrupt the listing.
func validTransferName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if len(name) > transferNameMax || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

// countingReader tracks how many bytes crossed the wire so the audit row
// records the uploaded size without a second stat round-trip.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// transferMutationResponse answers PUT and DELETE with the acted-on file.
type transferMutationResponse struct {
	InstanceID string `json:"instance_id"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
}

// transferListResponse answers the listing.
type transferListResponse struct {
	InstanceID string                 `json:"instance_id"`
	Files      []manager.TransferFile `json:"files"`
}

// transferRequestFrom gathers the common handler inputs: the session's
// user and the optional instance selector, which lives in the query string
// because PUT/GET carry raw bodies, not JSON.
func transferRequestFrom(r *http.Request, name string) manager.TransferRequest {
	return manager.TransferRequest{
		UserID:     sessionFrom(r).UserID,
		InstanceID: strings.TrimSpace(r.URL.Query().Get("instance_id")),
		Name:       name,
	}
}

// transferPagePath is the browser screen for the transfer API. The API
// itself stays at /niwari/transfer (JSON) and /niwari/transfer/<name>, so
// the page cannot share those paths without changing the API contract.
const transferPagePath = "/niwari/home/files"

// handleTransferPage renders the browser transfer screen. The page only
// carries the shell, CSRF meta tag and localized labels; transfer.js talks
// to the existing /niwari/transfer API for every operation.
func (s *Server) handleTransferPage(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.TransferMaxSize = transferMaxSize
	s.render(w, r, http.StatusOK, "transfer.html", data)
}

// handleTransferUpload PUTs the raw request body into the caller's
// instance as /data/transfer/<name>, overwriting any existing file.
func (s *Server) handleTransferUpload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validTransferName(name) {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.transfer_name_invalid"))
		return
	}
	if r.ContentLength > transferMaxSize {
		writeJSONError(w, http.StatusRequestEntityTooLarge, s.tr(r, "error.transfer_too_large"))
		return
	}
	// MaxBytesReader turns a body that streams past the cap into a precise
	// error, covering chunked uploads that never announced a size, and
	// caps an oversized urlencoded body a client may have sent.
	counted := &countingReader{r: http.MaxBytesReader(w, r.Body, transferMaxSize)}
	outcome, err := s.manager.TransferUpload(r.Context(), transferRequestFrom(r, name), counted)
	if err != nil {
		s.transferError(w, r, outcome.Instance, err)
		return
	}
	s.auditTransfer(r.Context(), sessionFrom(r).UserID, "transfer_upload", outcome, counted.n)
	writeJSONValue(w, http.StatusOK, transferMutationResponse{InstanceID: outcome.Instance.ID, Name: name, Size: counted.n})
}

// handleTransferDownload streams the named file out of the caller's
// instance. The bytes flow from the container pipe straight to the client;
// the gateway never buffers the whole file.
func (s *Server) handleTransferDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validTransferName(name) {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.transfer_name_invalid"))
		return
	}
	stream, err := s.manager.TransferDownload(r.Context(), transferRequestFrom(r, name))
	if err != nil {
		s.transferError(w, r, store.Instance{}, err)
		return
	}
	defer stream.Release()
	s.auditTransfer(r.Context(), sessionFrom(r).UserID, "transfer_download", stream.Outcome, stream.Size)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(stream.Size, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, stream.Content); err != nil {
		// The client hung up or the container stream broke mid-file. The
		// headers are already out, so the audit row is all that remains.
		s.log.Warn("transfer download stream failed", "user", sessionFrom(r).UserID, "instance", stream.Outcome.Instance.ID, "name", name, "error", err)
	}
}

// handleTransferList lists the caller's transfer directory as JSON.
func (s *Server) handleTransferList(w http.ResponseWriter, r *http.Request) {
	outcome, files, err := s.manager.TransferList(r.Context(), transferRequestFrom(r, ""))
	if err != nil {
		s.transferError(w, r, outcome.Instance, err)
		return
	}
	s.auditTransfer(r.Context(), sessionFrom(r).UserID, "transfer_list", outcome, int64(len(files)))
	writeJSONValue(w, http.StatusOK, transferListResponse{InstanceID: outcome.Instance.ID, Files: files})
}

// handleTransferDelete removes the named file from the caller's instance.
func (s *Server) handleTransferDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validTransferName(name) {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.transfer_name_invalid"))
		return
	}
	outcome, err := s.manager.TransferDelete(r.Context(), transferRequestFrom(r, name))
	if err != nil {
		s.transferError(w, r, outcome.Instance, err)
		return
	}
	s.auditTransfer(r.Context(), sessionFrom(r).UserID, "transfer_delete", outcome, outcome.Size)
	writeJSONValue(w, http.StatusOK, transferMutationResponse{InstanceID: outcome.Instance.ID, Name: name, Size: outcome.Size})
}

// transferError maps manager failures onto the API's status codes: a
// tripped size cap is 413, a missing file or instance is 404, an ambiguous
// multi-instance account is 400 (the shell API's rule), and anything else
// is a 502 naming the instance in the log.
func (s *Server) transferError(w http.ResponseWriter, r *http.Request, instance store.Instance, err error) {
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytesErr):
		writeJSONError(w, http.StatusRequestEntityTooLarge, s.tr(r, "error.transfer_too_large"))
	case errors.Is(err, runtime.ErrFileNotFound), errors.Is(err, store.ErrNotFound):
		message := s.tr(r, "error.transfer_not_found")
		if errors.Is(err, store.ErrNotFound) {
			message = s.tr(r, "error.transfer_instance_not_found")
		}
		writeJSONError(w, http.StatusNotFound, message)
	case errors.Is(err, manager.ErrInstanceSelectorRequired):
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.transfer_instance_required"))
	default:
		s.log.Warn("transfer failed", "user", sessionFrom(r).UserID, "instance", instance.ID, "error", err)
		writeJSONError(w, http.StatusBadGateway, s.tr(r, "error.transfer_failed"))
	}
}

// auditTransfer records the operation, the file name and its size. Uploads
// and deletions change state and go to the audit log; downloads and listings
// only pass data through and go to the access log. File contents are never
// stored in either table. A failed write never fails the surrounding request,
// matching the shell handler's contract.
func (s *Server) auditTransfer(ctx context.Context, actorID, action string, outcome manager.TransferOutcome, size int64) {
	detail := fmt.Sprintf("name=%q; size=%d", outcome.Name, size)
	if action == "transfer_list" {
		detail = fmt.Sprintf("files=%d", size)
	}
	targetName := s.instanceAuditTarget(ctx, outcome.Instance.ID)
	var err error
	if action == "transfer_download" || action == "transfer_list" {
		err = s.access(ctx, actorID, action, outcome.Instance.ID, targetName, detail)
	} else {
		err = s.audit(ctx, actorID, action, outcome.Instance.ID, targetName, detail)
	}
	if err != nil {
		s.log.Warn("write transfer audit entry failed", "user", actorID, "instance", outcome.Instance.ID, "error", err)
	}
}
