package cli

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

func cmdTransfer(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if len(args) == 0 {
		return &usageError{message: "transfer requires a subcommand: put, get, list, rm"}
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "put":
		return transferPutCommand(client, opts, jsonMode, rest)
	case "get":
		return transferGetCommand(client, opts, jsonMode, rest)
	case "list":
		if _, err := wantPositionals(rest, 0, "transfer list"); err != nil {
			return err
		}
		return transferListCommand(client, opts, jsonMode)
	case "rm":
		names, err := wantPositionals(rest, 1, "transfer rm")
		if err != nil {
			return err
		}
		return transferRmCommand(client, opts, jsonMode, names[0])
	default:
		return &usageError{message: fmt.Sprintf("unknown transfer subcommand %q", sub)}
	}
}

func transferPutCommand(client *apiClient, opts Options, jsonMode bool, args []string) error {
	positionals, flags, err := parseCommandArgs(args, map[string]string{"--name": "name"})
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return &usageError{message: "transfer put expects <file>"}
	}
	remoteName, hasName := flags["name"]
	if !hasName {
		remoteName = filepath.Base(positionals[0])
	}
	if remoteName == "" || remoteName == "." || remoteName == "/" {
		return &usageError{message: "remote file name must not be empty"}
	}
	file, err := os.Open(positionals[0])
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", positionals[0])
	}
	var result transferMutation
	if done, err := client.callJSON(opts, jsonMode, http.MethodPut, "/niwari/transfer/"+url.PathEscape(remoteName), file, "application/octet-stream", &result); done || err != nil {
		return err
	}
	return writeString(opts.Stdout, fmt.Sprintf("Uploaded %s (%d bytes) to instance %s.\n",
		textCell(result.Name), result.Size, textCell(result.InstanceID)))
}

func transferGetCommand(client *apiClient, opts Options, jsonMode bool, args []string) error {
	positionals, flags, err := parseCommandArgs(args, map[string]string{"-o": "output", "--output": "output"})
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return &usageError{message: "transfer get expects <name> [-o <file>]"}
	}
	name := positionals[0]
	outputPath := flags["output"]
	if outputPath == "-" {
		outputPath = ""
	}
	resp, err := client.do(http.MethodGet, "/niwari/transfer/"+url.PathEscape(name), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return err
	}
	if outputPath != "" {
		size, err := saveTransferFile(resp.Body, outputPath)
		if err != nil {
			return err
		}
		if jsonMode {
			return writeJSONValue(opts.Stdout, map[string]any{
				"name": name, "size": size, "path": outputPath,
			})
		}
		return writeString(opts.Stdout, fmt.Sprintf("Saved %s to %s (%d bytes).\n",
			textCell(name), outputPath, size))
	}
	if jsonMode {
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		return writeJSONValue(opts.Stdout, map[string]any{
			"name":           name,
			"size":           len(data),
			"content_base64": base64.StdEncoding.EncodeToString(data),
		})
	}
	_, err = io.Copy(opts.Stdout, resp.Body)
	return err
}

func saveTransferFile(body io.Reader, path string) (int64, error) {
	file, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	size, copyErr := io.Copy(file, body)
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(path)
		return 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return 0, closeErr
	}
	return size, nil
}

func transferListCommand(client *apiClient, opts Options, jsonMode bool) error {
	var list transferListResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/transfer", nil, "", &list); done || err != nil {
		return err
	}
	if len(list.Files) == 0 {
		return writeString(opts.Stdout, "No files.\n")
	}
	rows := make([][]string, 0, len(list.Files))
	for _, file := range list.Files {
		rows = append(rows, []string{file.Name, fmt.Sprintf("%d", file.Size), humanTime(file.ModifiedAt)})
	}
	if err := writeString(opts.Stdout, "Instance: "+textCell(list.InstanceID)+"\n"); err != nil {
		return err
	}
	return writeTable(opts.Stdout, []string{"NAME", "SIZE", "MODIFIED"}, rows)
}

func transferRmCommand(client *apiClient, opts Options, jsonMode bool, name string) error {
	var result transferMutation
	if done, err := client.callJSON(opts, jsonMode, http.MethodDelete, "/niwari/transfer/"+url.PathEscape(name), nil, "", &result); done || err != nil {
		return err
	}
	return writeString(opts.Stdout, fmt.Sprintf("Deleted %s (%d bytes).\n", textCell(result.Name), result.Size))
}

// ---------- secret ----------
