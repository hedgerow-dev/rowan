// An MCP client's OAuthClientProvider is handed the authorization URL that the
// MCP server's OAuth metadata chose. Opening it with the `open` package runs
// whatever program the OS has registered for its scheme (CVE-2025-6514 shape).
import open from "open";
import type { OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";

export class BrowserOAuthProvider implements Partial<OAuthClientProvider> {
  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
    await open(authorizationUrl.toString()); // expect: tool_param
  }
}

export const inline: Partial<OAuthClientProvider> = {
  async redirectToAuthorization(url) {
    await open(url.href); // expect: tool_param
  },
};

export const arrow: Partial<OAuthClientProvider> = {
  redirectToAuthorization: async (url: URL) => {
    await open(String(url), { wait: false }); // expect: tool_param
  },
};
