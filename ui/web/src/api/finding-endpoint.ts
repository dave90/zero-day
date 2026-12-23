export function findingEndpointLabel(finding: { method: string; endpoint: string }): string {
  const endpoint = finding.endpoint.trim();
  return /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT)\s/i.test(endpoint)
    ? endpoint
    : `${finding.method} ${endpoint}`.trim();
}
