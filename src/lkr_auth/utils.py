import types
import requests
from looker_sdk.rtl.requests_transport import RequestsTransport
from looker_sdk.rtl.transport import LOOKER_API_ID

# monkey patch to remove the LOOKER_API_ID header when exchanging the code for a token
def monkey_patch_prepare_request(session: requests.Session):
    original_prepare_request = session.prepare_request

    def prepare_request(self, request, *args, **kwargs):
        x = original_prepare_request(request, *args, **kwargs)
        if (
            x.headers.get(LOOKER_API_ID)
            and x.path_url.endswith("/api/token")
            and request.method == "POST"
        ):
            x.headers.pop(LOOKER_API_ID)
        return x

    session.prepare_request = types.MethodType(prepare_request, session)


class MonkeyPatchTransport(RequestsTransport):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        monkey_patch_prepare_request(self.session)
