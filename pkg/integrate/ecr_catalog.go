package integrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// ECRCatalogRequest signs only a bounded DescribeRepositories operation on
// the standard commercial endpoint. It never acquires or authorizes a pull.
func ECRCatalogRequest(ctx context.Context, registry, authority string, size int, next string, cred AWSCredentials) (*http.Request, error) {
	host := ecrHost.FindStringSubmatch(registry)
	if host == nil || host[2] != "" || host[4] != "amazonaws.com" || strings.HasPrefix(host[3], "us-gov-") ||
		authority != "api.ecr."+host[3]+".amazonaws.com" || size < 1 || size > 100 || len(next) > 2048 || cred.AccessKeyID == "" || cred.SecretAccessKey == "" || cred.SessionToken == "" {
		return nil, errors.New("invalid temporary ECR listing scope")
	}
	payload := map[string]any{"maxResults": size, "registryId": host[1]}
	if next != "" {
		payload["nextToken"] = next
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+authority+"/", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories")
	signAWS(req, body, cred, host[3], "ecr", time.Now())
	return req, nil
}
