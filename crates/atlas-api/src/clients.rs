use crate::schema::{rpc_names, snake_case, streaming_rpcs};

pub fn typescript(proto: &str) -> String {
    let mut out = String::from(
        "export type AtlasClientOptions = {\n  baseUrl: string;\n};\n\nexport class AtlasClient {\n  constructor(private readonly options: AtlasClientOptions) {}\n\n  async call<T>(rpc: string, body: unknown): Promise<T> {\n    const path = `/v1/${rpc.replace(/[A-Z]/g, (ch, index) =>\n      index === 0 ? ch.toLowerCase() : `_${ch.toLowerCase()}`\n    )}`;\n    const response = await fetch(`${this.options.baseUrl}${path}`, {\n      method: \"POST\",\n      headers: { \"content-type\": \"application/json\" },\n      body: JSON.stringify(body),\n    });\n    if (response.status === 404) {\n      throw new Error(\"not found\");\n    }\n    if (!response.ok) {\n      throw new Error(`request failed: ${response.status}`);\n    }\n    return (await response.json()) as T;\n  }\n",
    );
    for rpc in rpc_names(proto) {
        if streaming_rpcs().contains(&rpc.as_str()) {
            continue;
        }
        let method = lower_camel(&rpc);
        out.push_str(&format!(
            "\n  {method}(body: unknown) {{\n    return this.call(\"{rpc}\", body);\n  }}\n"
        ));
    }
    out.push_str("}\n");
    out
}

pub fn python(proto: &str) -> String {
    let mut out = String::from(
        "import json\nimport urllib.error\nimport urllib.request\n\n\ndef _path(rpc: str) -> str:\n    out = []\n    for index, ch in enumerate(rpc):\n        if ch.isupper():\n            if index:\n                out.append(\"_\")\n            out.append(ch.lower())\n        else:\n            out.append(ch)\n    return \"/v1/\" + \"\".join(out)\n\n\nclass AtlasClient:\n    def __init__(self, base_url: str):\n        self.base_url = base_url.rstrip(\"/\")\n\n    def call(self, rpc: str, body: dict):\n        request = urllib.request.Request(\n            self.base_url + _path(rpc),\n            data=json.dumps(body).encode(\"utf-8\"),\n            headers={\"content-type\": \"application/json\"},\n            method=\"POST\",\n        )\n        try:\n            with urllib.request.urlopen(request) as response:\n                return json.loads(response.read().decode(\"utf-8\"))\n        except urllib.error.HTTPError as err:\n            if err.code == 404:\n                raise FileNotFoundError(\"not found\") from err\n            raise\n",
    );
    for rpc in rpc_names(proto) {
        if streaming_rpcs().contains(&rpc.as_str()) {
            continue;
        }
        out.push_str(&format!(
            "\n    def {}(self, body: dict):\n        return self.call(\"{rpc}\", body)\n",
            snake_case(&rpc)
        ));
    }
    out
}

fn lower_camel(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}
