package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
)

type accessConfig struct {
	ServerURL string `json:"serverUrl"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Insecure  bool   `json:"allowInsecureConnections"`
}

type deployConfig struct{}

func deploy(ctx context.Context, access accessConfig, _ deployConfig, cert, key string, _ *slog.Logger) error {
	if access.Password == "" {
		return fmt.Errorf("password is required")
	}
	if access.Username == "" {
		access.Username = "admin"
	}
	if access.ServerURL == "" {
		access.ServerURL = "https://192.168.9.1"
	}
	client, err := newAPIClient(access.ServerURL, true, access.Insecure)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	// Both encodings are required by the iKuai management login protocol.
	checksum := md5.Sum([]byte(access.Password))
	login, _ := json.Marshal(map[string]string{
		"username": access.Username, "passwd": hex.EncodeToString(checksum[:]),
		"pass": base64.StdEncoding.EncodeToString([]byte("salt_11" + access.Password)), "remember_password": "",
	})
	headers := http.Header{"Content-Type": {"application/json"}}
	response, err := client.request(ctx, http.MethodPost, "/Action/login", bytes.NewReader(login), headers)
	if err != nil {
		return fmt.Errorf("log in to iKuai: %w", err)
	}
	if err := checkAction(response, "log in to iKuai"); err != nil {
		return err
	}
	if len(response.cookies) == 0 || response.cookies[0].Value == "" {
		return fmt.Errorf("iKuai did not return a session cookie")
	}
	cookie := response.cookies[0]
	cookieHeader := (&http.Cookie{Name: cookie.Name, Value: cookie.Value}).String()
	usernameCookie := (&http.Cookie{Name: "username", Value: access.Username}).String()
	headers.Set("Cookie", cookieHeader+"; "+usernameCookie+"; login=1")

	pemEncoding := strings.NewReplacer("\r\n", "\n", "\n", "@", " ", "#")
	save, _ := json.Marshal(map[string]any{
		"func_name": "key_manager", "action": "save",
		"param": map[string]any{
			"id": 1, "enabled": "yes", "comment": "",
			"ca": pemEncoding.Replace(cert), "key": pemEncoding.Replace(key),
		},
	})
	response, err = client.request(ctx, http.MethodPost, "/Action/call", bytes.NewReader(save), headers)
	if err != nil {
		return fmt.Errorf("save iKuai certificate: %w", err)
	}
	return checkAction(response, "save iKuai certificate")
}

func checkAction(response apiResponse, action string) error {
	if err := response.checkStatus(action); err != nil {
		return err
	}
	var result struct {
		ErrMsg string
	}
	if err := json.Unmarshal(response.body, &result); err != nil {
		return fmt.Errorf("%s returned an invalid response", action)
	}
	if result.ErrMsg != "Success" {
		return fmt.Errorf("%s was rejected", action)
	}
	return nil
}
