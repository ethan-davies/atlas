export type AtlasClientOptions = {
  baseUrl: string;
};

export class AtlasClient {
  constructor(private readonly options: AtlasClientOptions) {}

  async call<T>(rpc: string, body: unknown): Promise<T> {
    const path = `/v1/${rpc.replace(/[A-Z]/g, (ch, index) =>
      index === 0 ? ch.toLowerCase() : `_${ch.toLowerCase()}`
    )}`;
    const response = await fetch(`${this.options.baseUrl}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (response.status === 404) {
      throw new Error("not found");
    }
    if (!response.ok) {
      throw new Error(`request failed: ${response.status}`);
    }
    return (await response.json()) as T;
  }

  health(body: unknown) {
    return this.call("Health", body);
  }

  metrics(body: unknown) {
    return this.call("Metrics", body);
  }

  challenge(body: unknown) {
    return this.call("Challenge", body);
  }

  authenticate(body: unknown) {
    return this.call("Authenticate", body);
  }

  exchangeToken(body: unknown) {
    return this.call("ExchangeToken", body);
  }

  refresh(body: unknown) {
    return this.call("Refresh", body);
  }

  revokeSession(body: unknown) {
    return this.call("RevokeSession", body);
  }

  introspect(body: unknown) {
    return this.call("Introspect", body);
  }

  linkUserKey(body: unknown) {
    return this.call("LinkUserKey", body);
  }

  createDelegation(body: unknown) {
    return this.call("CreateDelegation", body);
  }

  exchangeDelegation(body: unknown) {
    return this.call("ExchangeDelegation", body);
  }

  createRepository(body: unknown) {
    return this.call("CreateRepository", body);
  }

  listRepositories(body: unknown) {
    return this.call("ListRepositories", body);
  }

  getRepository(body: unknown) {
    return this.call("GetRepository", body);
  }

  updateRepository(body: unknown) {
    return this.call("UpdateRepository", body);
  }

  deleteRepository(body: unknown) {
    return this.call("DeleteRepository", body);
  }

  listRefs(body: unknown) {
    return this.call("ListRefs", body);
  }

  viewTree(body: unknown) {
    return this.call("ViewTree", body);
  }

  viewFile(body: unknown) {
    return this.call("ViewFile", body);
  }

  viewLog(body: unknown) {
    return this.call("ViewLog", body);
  }

  viewDiff(body: unknown) {
    return this.call("ViewDiff", body);
  }

  viewBlame(body: unknown) {
    return this.call("ViewBlame", body);
  }

  viewCompare(body: unknown) {
    return this.call("ViewCompare", body);
  }

  fetch(body: unknown) {
    return this.call("Fetch", body);
  }

  push(body: unknown) {
    return this.call("Push", body);
  }

  prepareCommit(body: unknown) {
    return this.call("PrepareCommit", body);
  }

  submitCommit(body: unknown) {
    return this.call("SubmitCommit", body);
  }

  updateRef(body: unknown) {
    return this.call("UpdateRef", body);
  }

  createTag(body: unknown) {
    return this.call("CreateTag", body);
  }

  merge(body: unknown) {
    return this.call("Merge", body);
  }

  revert(body: unknown) {
    return this.call("Revert", body);
  }

  cherryPick(body: unknown) {
    return this.call("CherryPick", body);
  }

  syncAccessLog(body: unknown) {
    return this.call("SyncAccessLog", body);
  }

  listScopes(body: unknown) {
    return this.call("ListScopes", body);
  }

  listPrincipals(body: unknown) {
    return this.call("ListPrincipals", body);
  }

  listGroups(body: unknown) {
    return this.call("ListGroups", body);
  }

  publish(body: unknown) {
    return this.call("Publish", body);
  }

  schedulePublish(body: unknown) {
    return this.call("SchedulePublish", body);
  }

  listSecrets(body: unknown) {
    return this.call("ListSecrets", body);
  }

  rotateSecret(body: unknown) {
    return this.call("RotateSecret", body);
  }

  renderSecret(body: unknown) {
    return this.call("RenderSecret", body);
  }

  postStatus(body: unknown) {
    return this.call("PostStatus", body);
  }

  listStatuses(body: unknown) {
    return this.call("ListStatuses", body);
  }

  putExtension(body: unknown) {
    return this.call("PutExtension", body);
  }

  getExtension(body: unknown) {
    return this.call("GetExtension", body);
  }

  listExtensions(body: unknown) {
    return this.call("ListExtensions", body);
  }

  registerWebhook(body: unknown) {
    return this.call("RegisterWebhook", body);
  }

  listWebhooks(body: unknown) {
    return this.call("ListWebhooks", body);
  }

  auditLog(body: unknown) {
    return this.call("AuditLog", body);
  }

  backup(body: unknown) {
    return this.call("Backup", body);
  }

  serverPrincipal(body: unknown) {
    return this.call("ServerPrincipal", body);
  }

  createPullRequest(body: unknown) {
    return this.call("CreatePullRequest", body);
  }

  listPullRequests(body: unknown) {
    return this.call("ListPullRequests", body);
  }

  getPullRequest(body: unknown) {
    return this.call("GetPullRequest", body);
  }

  commentPullRequest(body: unknown) {
    return this.call("CommentPullRequest", body);
  }

  reviewPullRequest(body: unknown) {
    return this.call("ReviewPullRequest", body);
  }

  mergePullRequest(body: unknown) {
    return this.call("MergePullRequest", body);
  }
}
