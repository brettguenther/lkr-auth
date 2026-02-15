# lkr-auth

A standalone Python package for Looker API authentication, decoupled from [`lkrdev/cli`](https://github.com/lkrdev/cli).

## Installation

```bash
pip install lkr-auth
```

## Usage

Prior to use, a OAuth client needs to be registered with Looker. See the API docs for more information: [https://docs.cloud.google.com/looker/docs/reference/looker-api/latest/methods/Auth/register_oauth_client_app](https://docs.cloud.google.com/looker/docs/reference/looker-api/latest/methods/Auth/register_oauth_client_app)

This can be done via Looker API Explorer to Register an OAuth App (https://your.looker.instance.com/extensions/marketplace_extension_api_explorer::api-explorer/4.0/methods/Auth/register_oauth_client_app)

1. Enter lkr-cli as the client_id
2. Enter the following payload in the body

```json
{
  "redirect_uri": "http://localhost:8000/callback",
  "display_name": "LKR apps",
  "description": "lkr auth powered application",
  "enabled": true
}
```

3. Copy the client_guid and callback uri from the response into the LkrAuthConfig

```python
from lkr_auth import get_auth, LkrAuthConfig

config = LkrAuthConfig(
    oauth_client_id="my-client-id",
    oauth_redirect_uri="http://localhost:8000/callback"
)

auth = get_auth(config)
sdk = auth.get_current_sdk()
# use sdk...
```

## Advanced Usage: Implementing Login Flow

If you are building a tool that needs to authenticate with Looker using OAuth, you can use the `OAuth2PKCE` class.

### 1. Configuration

Define your configuration, including the OAuth client details and the Looker instance URL.

```python
from lkr_auth.models import LkrAuthConfig
from lkr_auth.auth import SqlLiteAuth
from lkr_auth.oauth import OAuth2PKCE

config = LkrAuthConfig(
    oauth_client_id="your-client-id",
    oauth_redirect_uri="http://localhost:8000/callback",
    use_production=True # or False for dev mode
)
base_url = "https://your-looker-instance.com"
instance_name = "default"
```

### 2. Implement the Login Logic

Use `OAuth2PKCE` to handle the PKCE flow and `SqlLiteAuth` to store the credentials.

```python
def login():
    # Callback to handle new tokens (optional logging)
    def new_token_callback(token):
        print("Received new token")

    pkce = OAuth2PKCE(
        config=config,
        new_token_callback=new_token_callback
    )

    # 1. Initiate Login (opens browser)
    login_response = pkce.initiate_login(base_url)
    if not login_response.get("auth_code"):
         print("Failed to get authorization code")
         return

    # 2. Set the auth code (required step)
    pkce.auth_code = login_response["auth_code"]

    # 3. Exchange code for token
    token = pkce.exchange_code_for_token()

    # 4. Save to SQLite DB
    with SqlLiteAuth(config) as auth_db:
        auth_db.add_auth(
            instance_name=instance_name,
            base_url=base_url,
            access_token=token,
            use_production=config.use_production
        )
    print("Successfully logged in!")
```

### 3. Use the Authenticated SDK

Once logged in, you can easily get an authenticated SDK client.

```python
with SqlLiteAuth(config) as auth_db:
    # This automatically handles token refresh if needed
    sdk = auth_db.get_current_sdk()
    
    me = sdk.me()
    print(f"Logged in as {me.display_name}")
```

