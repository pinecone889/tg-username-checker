package fragment

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"strings"
)

const (
	oracleStage6BlockedDetails = "Недоступен по Fragment Oracle (Stage 6: Auction invalid) — зарезервирован/ограничен в Telegram"
	oracleStage7BlockedDetails = "Недоступен по Fragment Oracle (Stage 7: Username invalid) — занят/заблокирован/зарезервирован в Telegram"
)

type fragmentOwnersResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

type fragmentOfferResponse struct {
	ReqID  string          `json:"req_id"`
	MinFee json.RawMessage `json:"min_fee"`
	Error  string          `json:"error"`
}

// ParseFragmentOwnersResponse classifies an HTTP response from Fragment's
// read-only getOwnersHistory(type=1) RPC into "SOLD", "ORACLE_BLOCKED",
// "EMPTY", "SESSION_EXPIRED", "RATE_LIMITED", "BLOCKED", "ERROR", or "UNKNOWN".
func ParseFragmentOwnersResponse(httpStatus int, body string, username string) (stageStatus, summary string) {
	if st, sum, done := classifyFragmentAPIHTTP(httpStatus, body); done {
		return st, sum
	}
	_ = username

	var parsed fragmentOwnersResponse
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		snippet := compactSnippet(body, 120)
		if snippet == "" {
			return "UNKNOWN", "unrecognized fragment owners history response"
		}
		return "UNKNOWN", snippet
	}

	if parsed.OK {
		return "SOLD", "история аукциона/NFT на Fragment"
	}

	unescapedErr := strings.TrimSpace(html.UnescapeString(parsed.Error))
	errLower := strings.ToLower(unescapedErr)
	switch {
	case strings.Contains(errLower, "auction invalid"):
		return "ORACLE_BLOCKED", "Auction invalid"
	case strings.Contains(errLower, "auction not found"):
		return "EMPTY", "история аукциона не найдена"
	case strings.Contains(errLower, "bad request"):
		return "SESSION_EXPIRED", "сессия Fragment устарела"
	case errLower != "":
		return "UNKNOWN", truncateRunes(cleanHTMLText(unescapedErr), 120)
	default:
		return "UNKNOWN", "unrecognized fragment owners history JSON payload"
	}
}

// CheckFragmentOwnersHistory runs Stage 6 (pure read-only getOwnersHistory)
// reusing the caller's proxied *http.Client and per-proxy *PeerSession.
func CheckFragmentOwnersHistory(
	ctx context.Context,
	client *http.Client,
	sess *PeerSession,
	peerBaseURL string,
	username string,
) (stageStatus, summary string, httpStatus int, err error) {
	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	form := url.Values{}
	form.Set("method", "getOwnersHistory")
	form.Set("type", "1")
	form.Set("username", normalizedUser)
	form.Set("offset_id", "0")
	return doFragmentAPI(ctx, client, sess, peerBaseURL, normalizedUser, form, ParseFragmentOwnersResponse)
}

// ParseFragmentOfferOracleResponse classifies an HTTP response from Fragment's
// initOfferRequest(type=1) RPC into "TAKEN", "ORACLE_BLOCKED", "EMPTY",
// "SESSION_EXPIRED", "RATE_LIMITED", "BLOCKED", "ERROR", or "UNKNOWN".
func ParseFragmentOfferOracleResponse(httpStatus int, body string, username string) (stageStatus, summary string) {
	if st, sum, done := classifyFragmentAPIHTTP(httpStatus, body); done {
		return st, sum
	}
	_ = username

	var parsed fragmentOfferResponse
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		snippet := compactSnippet(body, 120)
		if snippet == "" {
			return "UNKNOWN", "unrecognized fragment offer oracle response"
		}
		return "UNKNOWN", snippet
	}

	if strings.TrimSpace(parsed.ReqID) != "" || hasNonEmptyRawJSONValue(parsed.MinFee) {
		return "TAKEN", "активный юзернейм (доступен оффер на Fragment)"
	}

	unescapedErr := strings.TrimSpace(html.UnescapeString(parsed.Error))
	errLower := strings.ToLower(unescapedErr)
	switch {
	case strings.Contains(errLower, "username invalid"):
		return "ORACLE_BLOCKED", "Username invalid"
	case strings.Contains(errLower, "can't make an offer for this username"):
		return "EMPTY", "прошёл проверку Fragment Offer Oracle"
	case strings.Contains(errLower, "bad request"):
		return "SESSION_EXPIRED", "сессия Fragment устарела"
	case errLower != "":
		return "UNKNOWN", truncateRunes(cleanHTMLText(unescapedErr), 120)
	default:
		return "UNKNOWN", "unrecognized fragment offer oracle JSON payload"
	}
}

// CheckFragmentOfferOracle runs Stage 7 (initOfferRequest) on surviving 5+-char
// candidates reusing the caller's proxied *http.Client and per-proxy *PeerSession.
func CheckFragmentOfferOracle(
	ctx context.Context,
	client *http.Client,
	sess *PeerSession,
	peerBaseURL string,
	username string,
) (stageStatus, summary string, httpStatus int, err error) {
	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	form := url.Values{}
	form.Set("method", "initOfferRequest")
	form.Set("type", "1")
	form.Set("username", normalizedUser)
	return doFragmentAPI(ctx, client, sess, peerBaseURL, normalizedUser, form, ParseFragmentOfferOracleResponse)
}

func hasNonEmptyRawJSONValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != `""`
}
