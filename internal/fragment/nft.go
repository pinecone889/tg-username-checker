package fragment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// DefaultNFTBaseURL is the public Fragment TON NFT metadata origin.
const DefaultNFTBaseURL = "https://nft.fragment.com"

const maxNFTBodyBytes = 64 << 10 // 64 KiB

type fragmentNFTMetadata struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Image       string `json:"image"`
}

// ParseFragmentNFTResponse classifies an HTTP response from
// https://nft.fragment.com/username/{username}.json into "MINTED", "ABSENT",
// "RATE_LIMITED", "BLOCKED", "ERROR", or "UNKNOWN".
func ParseFragmentNFTResponse(httpStatus int, body string, username string) (nftStatus, summary string) {
	lowerBody := strings.ToLower(body)
	hasCF := containsCloudflareMarker(lowerBody)
	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))

	switch httpStatus {
	case 429:
		return "RATE_LIMITED", "HTTP 429 Too Many Requests"
	case 403, 503:
		if hasCF {
			return "BLOCKED", fmt.Sprintf("HTTP %d (Cloudflare challenge)", httpStatus)
		}
		return "BLOCKED", fmt.Sprintf("HTTP %d", httpStatus)
	case 404:
		return "ABSENT", "не выпущен"
	case 200:
		// proceed below
	default:
		return "ERROR", fmt.Sprintf("HTTP %d", httpStatus)
	}

	if hasCF {
		return "BLOCKED", "Cloudflare challenge"
	}

	var meta fragmentNFTMetadata
	if err := json.Unmarshal([]byte(body), &meta); err != nil {
		snippet := compactSnippet(body, 120)
		if snippet == "" {
			return "UNKNOWN", "unrecognized nft.fragment.com response"
		}
		return "UNKNOWN", snippet
	}

	nameMatch := normalizedUser != "" && strings.EqualFold(strings.TrimSpace(meta.Name), "@"+normalizedUser)
	refMatch := strings.Contains(strings.ToLower(meta.Image+meta.Description), "nft.fragment.com")
	if nameMatch || refMatch {
		return "MINTED", "коллекционный TON NFT"
	}

	return "UNKNOWN", "unrecognized nft.fragment.com JSON payload"
}

// CheckFragmentNFT fetches {nftBaseURL}/username/{username}.json reusing the
// exact caller *http.Client (preserving its proxy, TCP kill-switch, remote DNS,
// and zero cookie jar).
func CheckFragmentNFT(ctx context.Context, client *http.Client, nftBaseURL, username string) (nftStatus, summary string, httpStatus int, err error) {
	if client == nil {
		return "", "", 0, errors.New("nil http client")
	}
	if nftBaseURL == "" {
		nftBaseURL = DefaultNFTBaseURL
	}
	nftBaseURL = strings.TrimRight(nftBaseURL, "/")

	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	targetURL := nftBaseURL + "/username/" + url.PathEscape(normalizedUser) + ".json"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	setBrowserHeaders(req)
	req.Header.Set("Accept", "application/json, */*;q=0.8")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxNFTBodyBytes))
	if err != nil {
		return "", "", resp.StatusCode, fmt.Errorf("read body failed: %s", sanitizeError(err))
	}

	nftStatus, summary = ParseFragmentNFTResponse(resp.StatusCode, string(bodyBytes), normalizedUser)
	return nftStatus, summary, resp.StatusCode, nil
}
