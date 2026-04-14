// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package bitcoin implements a minimal Bitcoin JSON-RPC client sufficient for
// OpenTimestamps verification and optional wallet timestamping.
package bitcoin

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// RPCClient is a Bitcoin Core JSON-RPC client.
type RPCClient struct {
	url      string
	user     string
	password string
	client   *http.Client
	idSeq    int
}

// BlockHeader contains the fields we need from getblockheader.
type BlockHeader struct {
	Hash       string `json:"hash"`
	Height     int64  `json:"height"`
	MerkleRoot string `json:"merkleroot"` // big-endian hex (display format)
	Time       int64  `json:"time"`
}

// BlockInfo is returned by getblock.
type BlockInfo struct {
	Hash       string   `json:"hash"`
	Height     int64    `json:"height"`
	MerkleRoot string   `json:"merkleroot"`
	Time       int64    `json:"time"`
	Tx         []string `json:"tx"`
}

// NetworkParams holds network-specific settings.
type NetworkParams struct {
	Name    string
	RPCPort int
}

var (
	Mainnet = NetworkParams{Name: "mainnet", RPCPort: 8332}
	Testnet = NetworkParams{Name: "testnet", RPCPort: 18332}
	Regtest = NetworkParams{Name: "regtest", RPCPort: 18443}
)

// NewRPCClient creates a new Bitcoin RPC client.
// If serviceURL is empty, it reads credentials from bitcoin.conf.
func NewRPCClient(serviceURL string, network NetworkParams, httpClient *http.Client) (*RPCClient, error) {
	if httpClient == nil {
		httpClient = &http.Client{}
	}

	if serviceURL != "" {
		parsed, err := url.Parse(serviceURL)
		if err != nil {
			return nil, fmt.Errorf("invalid bitcoin node URL: %w", err)
		}
		user := ""
		password := ""
		if parsed.User != nil {
			user = parsed.User.Username()
			password, _ = parsed.User.Password()
		}
		return &RPCClient{
			url:      serviceURL,
			user:     user,
			password: password,
			client:   httpClient,
		}, nil
	}

	// Read from bitcoin.conf
	user, password, err := readBitcoinConf(network)
	if err != nil {
		return nil, fmt.Errorf("could not read bitcoin.conf: %w", err)
	}

	rpcURL := fmt.Sprintf("http://127.0.0.1:%d/", network.RPCPort)
	return &RPCClient{
		url:      rpcURL,
		user:     user,
		password: password,
		client:   httpClient,
	}, nil
}

// readBitcoinConf reads rpcuser/rpcpassword from bitcoin.conf.
func readBitcoinConf(network NetworkParams) (user, password string, err error) {
	confPath := bitcoinConfPath()
	data, err := os.ReadFile(confPath)
	if err != nil {
		return "", "", err
	}

	inSection := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			inSection = strings.EqualFold(line, "["+network.Name+"]")
			continue
		}
		if network.Name == "mainnet" && !inSection {
			// mainnet settings are at top level
		} else if !inSection {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch key {
		case "rpcuser":
			user = val
		case "rpcpassword":
			password = val
		}
	}
	if user == "" {
		return "", "", fmt.Errorf("rpcuser not found in bitcoin.conf")
	}
	return user, password, nil
}

func bitcoinConfPath() string {
	switch runtime.GOOS {
	case "windows":
		appData := os.Getenv("APPDATA")
		return filepath.Join(appData, "Bitcoin", "bitcoin.conf")
	case "darwin":
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "Library", "Application Support", "Bitcoin", "bitcoin.conf")
	default:
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".bitcoin", "bitcoin.conf")
	}
}

// rpcRequest sends a JSON-RPC request and returns the result bytes.
func (c *RPCClient) rpcRequest(method string, params []interface{}) (json.RawMessage, error) {
	c.idSeq++
	body, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "1.0",
		"id":      c.idSeq,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.user != "" {
		req.SetBasicAuth(c.user, c.password)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, &ConnectionError{cause: err}
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var rpcResp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		return nil, fmt.Errorf("invalid JSON response: %w", err)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("RPC error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	return rpcResp.Result, nil
}

// ConnectionError wraps network errors.
type ConnectionError struct{ cause error }

func (e *ConnectionError) Error() string { return e.cause.Error() }
func (e *ConnectionError) Unwrap() error { return e.cause }

// GetBlockCount returns the current block height.
func (c *RPCClient) GetBlockCount() (int64, error) {
	result, err := c.rpcRequest("getblockcount", nil)
	if err != nil {
		return 0, err
	}
	var count int64
	if err := json.Unmarshal(result, &count); err != nil {
		return 0, err
	}
	return count, nil
}

// GetBlockHash returns the block hash at height as little-endian bytes.
func (c *RPCClient) GetBlockHash(height int64) ([]byte, error) {
	result, err := c.rpcRequest("getblockhash", []interface{}{height})
	if err != nil {
		return nil, err
	}
	var hashHex string
	if err := json.Unmarshal(result, &hashHex); err != nil {
		return nil, err
	}
	// JSON-RPC returns big-endian (display format); reverse to little-endian
	hashBytes, err := hex.DecodeString(hashHex)
	if err != nil {
		return nil, err
	}
	return reverseBytes(hashBytes), nil
}

// GetBlockHeader returns the block header for the given block hash (little-endian bytes).
func (c *RPCClient) GetBlockHeader(blockHashLE []byte) (*BlockHeader, error) {
	// Convert little-endian bytes to big-endian hex for the RPC call
	hashHex := hex.EncodeToString(reverseBytes(blockHashLE))

	result, err := c.rpcRequest("getblockheader", []interface{}{hashHex, true})
	if err != nil {
		return nil, err
	}
	var header BlockHeader
	if err := json.Unmarshal(result, &header); err != nil {
		return nil, err
	}
	return &header, nil
}

// MerkleRootLE converts a block header's merkle root from the JSON-RPC big-endian
// display format to little-endian bytes (matching python-bitcoinlib's hashMerkleRoot).
func (h *BlockHeader) MerkleRootLE() ([]byte, error) {
	b, err := hex.DecodeString(h.MerkleRoot)
	if err != nil {
		return nil, err
	}
	return reverseBytes(b), nil
}

// GetBlock returns block info (including transaction list) for the given hash.
func (c *RPCClient) GetBlock(blockHashLE []byte) (*BlockInfo, error) {
	hashHex := hex.EncodeToString(reverseBytes(blockHashLE))
	result, err := c.rpcRequest("getblock", []interface{}{hashHex, 1})
	if err != nil {
		return nil, err
	}
	var block BlockInfo
	if err := json.Unmarshal(result, &block); err != nil {
		return nil, err
	}
	return &block, nil
}

// SendRawTransaction broadcasts a raw transaction and returns the txid (little-endian bytes).
func (c *RPCClient) SendRawTransaction(txHex string) ([]byte, error) {
	result, err := c.rpcRequest("sendrawtransaction", []interface{}{txHex})
	if err != nil {
		return nil, err
	}
	var txidHex string
	if err := json.Unmarshal(result, &txidHex); err != nil {
		return nil, err
	}
	txidBytes, err := hex.DecodeString(txidHex)
	if err != nil {
		return nil, err
	}
	return reverseBytes(txidBytes), nil
}

// FundRawTransactionResult holds the result of fundrawtransaction.
type FundRawTransactionResult struct {
	Hex       string  `json:"hex"`
	Fee       float64 `json:"fee"`
	ChangePos int     `json:"changepos"`
}

// FundRawTransaction adds inputs/change to a raw transaction.
func (c *RPCClient) FundRawTransaction(txHex string) (*FundRawTransactionResult, error) {
	result, err := c.rpcRequest("fundrawtransaction", []interface{}{txHex})
	if err != nil {
		return nil, err
	}
	var res FundRawTransactionResult
	if err := json.Unmarshal(result, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// SignRawTransactionResult holds the result of signrawtransactionwithwallet.
type SignRawTransactionResult struct {
	Hex      string `json:"hex"`
	Complete bool   `json:"complete"`
}

// SignRawTransaction signs a raw transaction using the wallet.
func (c *RPCClient) SignRawTransaction(txHex string) (*SignRawTransactionResult, error) {
	// Prefer signrawtransactionwithwallet (Bitcoin Core >= 0.17)
	result, err := c.rpcRequest("signrawtransactionwithwallet", []interface{}{txHex})
	if err != nil {
		// Fall back to the deprecated signrawtransaction
		result, err = c.rpcRequest("signrawtransaction", []interface{}{txHex})
		if err != nil {
			return nil, err
		}
	}
	var res SignRawTransactionResult
	if err := json.Unmarshal(result, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// GetTransactionResult holds the fields we need from gettransaction.
type GetTransactionResult struct {
	BlockHash string `json:"blockhash"`
}

// GetTransaction returns basic info about a wallet transaction.
func (c *RPCClient) GetTransaction(txidLE []byte) (*GetTransactionResult, error) {
	txidHex := hex.EncodeToString(reverseBytes(txidLE))
	result, err := c.rpcRequest("gettransaction", []interface{}{txidHex})
	if err != nil {
		return nil, err
	}
	var res GetTransactionResult
	if err := json.Unmarshal(result, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// BlockHashFromHex converts a big-endian hex block hash (as returned by JSON-RPC)
// to little-endian bytes.
func BlockHashFromHex(hashHex string) ([]byte, error) {
	b, err := hex.DecodeString(hashHex)
	if err != nil {
		return nil, err
	}
	return reverseBytes(b), nil
}

func reverseBytes(b []byte) []byte {
	r := make([]byte, len(b))
	for i, v := range b {
		r[len(b)-1-i] = v
	}
	return r
}
