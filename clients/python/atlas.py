import json
import urllib.error
import urllib.request


def _path(rpc: str) -> str:
    out = []
    for index, ch in enumerate(rpc):
        if ch.isupper():
            if index:
                out.append("_")
            out.append(ch.lower())
        else:
            out.append(ch)
    return "/v1/" + "".join(out)


class AtlasClient:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    def call(self, rpc: str, body: dict):
        request = urllib.request.Request(
            self.base_url + _path(rpc),
            data=json.dumps(body).encode("utf-8"),
            headers={"content-type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            if err.code == 404:
                raise FileNotFoundError("not found") from err
            raise

    def health(self, body: dict):
        return self.call("Health", body)

    def metrics(self, body: dict):
        return self.call("Metrics", body)

    def challenge(self, body: dict):
        return self.call("Challenge", body)

    def authenticate(self, body: dict):
        return self.call("Authenticate", body)

    def exchange_token(self, body: dict):
        return self.call("ExchangeToken", body)

    def refresh(self, body: dict):
        return self.call("Refresh", body)

    def revoke_session(self, body: dict):
        return self.call("RevokeSession", body)

    def introspect(self, body: dict):
        return self.call("Introspect", body)

    def link_user_key(self, body: dict):
        return self.call("LinkUserKey", body)

    def create_delegation(self, body: dict):
        return self.call("CreateDelegation", body)

    def exchange_delegation(self, body: dict):
        return self.call("ExchangeDelegation", body)

    def create_repository(self, body: dict):
        return self.call("CreateRepository", body)

    def list_repositories(self, body: dict):
        return self.call("ListRepositories", body)

    def get_repository(self, body: dict):
        return self.call("GetRepository", body)

    def update_repository(self, body: dict):
        return self.call("UpdateRepository", body)

    def delete_repository(self, body: dict):
        return self.call("DeleteRepository", body)

    def list_refs(self, body: dict):
        return self.call("ListRefs", body)

    def view_tree(self, body: dict):
        return self.call("ViewTree", body)

    def view_file(self, body: dict):
        return self.call("ViewFile", body)

    def view_log(self, body: dict):
        return self.call("ViewLog", body)

    def view_diff(self, body: dict):
        return self.call("ViewDiff", body)

    def view_blame(self, body: dict):
        return self.call("ViewBlame", body)

    def view_compare(self, body: dict):
        return self.call("ViewCompare", body)

    def fetch(self, body: dict):
        return self.call("Fetch", body)

    def push(self, body: dict):
        return self.call("Push", body)

    def prepare_commit(self, body: dict):
        return self.call("PrepareCommit", body)

    def submit_commit(self, body: dict):
        return self.call("SubmitCommit", body)

    def update_ref(self, body: dict):
        return self.call("UpdateRef", body)

    def create_tag(self, body: dict):
        return self.call("CreateTag", body)

    def merge(self, body: dict):
        return self.call("Merge", body)

    def revert(self, body: dict):
        return self.call("Revert", body)

    def cherry_pick(self, body: dict):
        return self.call("CherryPick", body)

    def sync_access_log(self, body: dict):
        return self.call("SyncAccessLog", body)

    def list_scopes(self, body: dict):
        return self.call("ListScopes", body)

    def list_principals(self, body: dict):
        return self.call("ListPrincipals", body)

    def list_groups(self, body: dict):
        return self.call("ListGroups", body)

    def publish(self, body: dict):
        return self.call("Publish", body)

    def schedule_publish(self, body: dict):
        return self.call("SchedulePublish", body)

    def list_secrets(self, body: dict):
        return self.call("ListSecrets", body)

    def rotate_secret(self, body: dict):
        return self.call("RotateSecret", body)

    def render_secret(self, body: dict):
        return self.call("RenderSecret", body)

    def post_status(self, body: dict):
        return self.call("PostStatus", body)

    def list_statuses(self, body: dict):
        return self.call("ListStatuses", body)

    def put_extension(self, body: dict):
        return self.call("PutExtension", body)

    def get_extension(self, body: dict):
        return self.call("GetExtension", body)

    def list_extensions(self, body: dict):
        return self.call("ListExtensions", body)

    def register_webhook(self, body: dict):
        return self.call("RegisterWebhook", body)

    def list_webhooks(self, body: dict):
        return self.call("ListWebhooks", body)

    def audit_log(self, body: dict):
        return self.call("AuditLog", body)

    def backup(self, body: dict):
        return self.call("Backup", body)

    def server_principal(self, body: dict):
        return self.call("ServerPrincipal", body)

    def create_pull_request(self, body: dict):
        return self.call("CreatePullRequest", body)

    def list_pull_requests(self, body: dict):
        return self.call("ListPullRequests", body)

    def get_pull_request(self, body: dict):
        return self.call("GetPullRequest", body)

    def comment_pull_request(self, body: dict):
        return self.call("CommentPullRequest", body)

    def review_pull_request(self, body: dict):
        return self.call("ReviewPullRequest", body)

    def merge_pull_request(self, body: dict):
        return self.call("MergePullRequest", body)
