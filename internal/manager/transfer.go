package manager

import (
	"context"
	"io"

	"github.com/mijime-slops/niwari/internal/store"
	"github.com/mijime-slops/niwari/internal/telemetry"
)

// transferDir is the only container path the transfer file API exposes. It
// lives on the instance volume (/data) and therefore survives container
// recreation, while the workspace itself stays out of reach.
const transferDir = "/data/transfer"

func transferPath(name string) string { return transferDir + "/" + name }

// TransferRequest selects an instance and a file for the transfer API. The
// name has already passed the handler's validation by the time it gets
// here; the path is assembled in one place so no caller can smuggle a
// separator into it.
type TransferRequest struct {
	UserID     string
	InstanceID string
	Name       string
}

// TransferFile is one entry of the transfer directory listing.
type TransferFile struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	ModifiedAt int64  `json:"modified_at"`
}

// TransferOutcome carries the resolved instance for error mapping and audit
// rows, plus the operated file and its size where the operation knows it.
type TransferOutcome struct {
	Instance store.Instance
	Service  store.Service
	Name     string
	Size     int64
}

// TransferUpload streams r into the caller's instance as the named file
// under transferDir, overwriting an existing file. The reader is consumed
// by the runtime, so its errors (including a size cap tripping at the HTTP
// layer) surface through the returned error.
func (m *Manager) TransferUpload(ctx context.Context, req TransferRequest, r io.Reader) (TransferOutcome, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return TransferOutcome{Instance: instance, Service: service, Name: req.Name}, err
	}
	defer lease.Release()
	outcome := TransferOutcome{Instance: instance, Service: service, Name: req.Name}
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_upload", instance.ID, instance.ServiceID, instance.UserID)
	err = m.runtime.WriteFile(spanCtx, instance.ContainerName, transferPath(req.Name), r)
	endSpan(err)
	return outcome, err
}

// TransferList lists the regular files in the caller's transfer directory.
func (m *Manager) TransferList(ctx context.Context, req TransferRequest) (TransferOutcome, []TransferFile, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return TransferOutcome{Instance: instance, Service: service}, nil, err
	}
	defer lease.Release()
	outcome := TransferOutcome{Instance: instance, Service: service}
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_list", instance.ID, instance.ServiceID, instance.UserID)
	files, err := m.runtime.ListFiles(spanCtx, instance.ContainerName, transferDir)
	endSpan(err)
	if err != nil {
		return outcome, nil, err
	}
	entries := make([]TransferFile, 0, len(files))
	for _, file := range files {
		entries = append(entries, TransferFile{Name: file.Name, Size: file.Size, ModifiedAt: file.ModTime})
	}
	return outcome, entries, nil
}

// TransferDelete removes the named file. A missing file is reported as
// runtime.ErrFileNotFound so the handler can distinguish it from a missing
// instance (store.ErrNotFound) when answering 404.
func (m *Manager) TransferDelete(ctx context.Context, req TransferRequest) (TransferOutcome, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return TransferOutcome{Instance: instance, Service: service, Name: req.Name}, err
	}
	defer lease.Release()
	outcome := TransferOutcome{Instance: instance, Service: service, Name: req.Name}
	path := transferPath(req.Name)
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_delete", instance.ID, instance.ServiceID, instance.UserID)
	// The size probe doubles as the existence gate, and lands in the audit
	// row; removing an unreadable file would be surprising, so the probe
	// failure is the operation's failure.
	size, err := m.runtime.FileSize(spanCtx, instance.ContainerName, path)
	if err == nil {
		err = m.runtime.RemoveFile(spanCtx, instance.ContainerName, path)
	}
	endSpan(err)
	if err != nil {
		return outcome, err
	}
	outcome.Size = size
	return outcome, nil
}

// TransferStream is an open download from the transfer directory. Content
// streams the file's bytes; Release must be called once the caller is
// done with it so the instance's active-connection slot is held for the
// whole stream, not just the setup.
type TransferStream struct {
	Outcome TransferOutcome
	Size    int64
	Content io.ReadCloser
	lease   *Lease
}

// TransferDownload opens the named file for streaming. The existence probe
// also fixes Size so the response can announce an exact Content-Length; a
// missing file is reported as runtime.ErrFileNotFound.
func (m *Manager) TransferDownload(ctx context.Context, req TransferRequest) (*TransferStream, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return nil, err
	}
	path := transferPath(req.Name)
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_download", instance.ID, instance.ServiceID, instance.UserID)
	size, err := m.runtime.FileSize(spanCtx, instance.ContainerName, path)
	if err == nil {
		var content io.ReadCloser
		content, err = m.runtime.ReadFile(spanCtx, instance.ContainerName, path)
		if err == nil {
			endSpan(nil)
			return &TransferStream{
				Outcome: TransferOutcome{Instance: instance, Service: service, Name: req.Name, Size: size},
				Size:    size,
				Content: content,
				lease:   lease,
			}, nil
		}
	}
	endSpan(err)
	lease.Release()
	return nil, err
}
