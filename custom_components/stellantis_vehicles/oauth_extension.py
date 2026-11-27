"""Login through the browser extension (Stellantis Vehicles Login Helper).

The login ends with a redirect to the mobile app scheme (mymap://...?code=...).
A web page cannot read it, but the browser extension can. This module connects
the extension to the config flow:

1. The config flow shows an external step whose URL is the start view of this
   module, with the flow id. Home Assistant opens it in a new browser tab.
2. The start view signs a `state` (a JWT with the flow id and the callback URL
   of this Home Assistant, as the browser sees it) and redirects to the login.
3. The login server returns the `state` in the app redirect. The extension
   reads the callback URL from it and opens it with the code and the `state`.
4. The callback view checks the signature and passes the code to the flow.

The extension only sends codes to Home Assistant addresses that its user
approved. The views need no Home Assistant login: the flow id is random, and
the callback only accepts a `state` signed by this Home Assistant.
"""
import logging
import secrets
from html import escape
from time import time
from urllib.parse import quote

import jwt
from aiohttp import web

from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import UnknownFlow

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

OAUTH_EXTENSION_START_PATH = "/api/stellantis_vehicles/oauth_start"
OAUTH_EXTENSION_CALLBACK_PATH = "/api/stellantis_vehicles/oauth_callback"

# Long enough to log in, short enough that an old login link is useless.
STATE_TTL_SECONDS = 15 * 60

JWT_ALGORITHM = "HS256"

DATA_OAUTH_EXTENSION = f"{DOMAIN}_oauth_extension"

FLOW_INPUT_CODE = "code"


def _data(hass: HomeAssistant) -> dict:
    """ Per-process data: signing secret and the login URL of each waiting flow. """
    if DATA_OAUTH_EXTENSION not in hass.data:
        hass.data[DATA_OAUTH_EXTENSION] = {
            # A new secret on each start: flows do not survive a restart either.
            "secret": secrets.token_hex(32),
            "pending": {},
            "views": False
        }
    return hass.data[DATA_OAUTH_EXTENSION]


def async_register_views(hass: HomeAssistant) -> None:
    """ Register the start and callback views, once per process. """
    data = _data(hass)
    if data["views"]:
        return
    hass.http.register_view(OAuthExtensionStartView())
    hass.http.register_view(OAuthExtensionCallbackView())
    data["views"] = True


def async_add_pending_flow(hass: HomeAssistant, flow_id: str, oauth_url: str) -> None:
    """ Remember the login URL of a flow that waits for the extension. """
    _data(hass)["pending"][flow_id] = oauth_url


def async_remove_pending_flow(hass: HomeAssistant, flow_id: str) -> None:
    _data(hass)["pending"].pop(flow_id, None)


def start_url(flow_id: str) -> str:
    """ URL of the external step. Relative, so the browser keeps the address it uses for Home Assistant. """
    return f"{OAUTH_EXTENSION_START_PATH}?flow_id={quote(flow_id)}"


def encode_state(hass: HomeAssistant, flow_id: str, redirect: str) -> str:
    now = int(time())
    payload = {"flow_id": flow_id, "redirect": redirect, "iat": now, "exp": now + STATE_TTL_SECONDS}
    return jwt.encode(payload, _data(hass)["secret"], algorithm=JWT_ALGORITHM)


def decode_state(hass: HomeAssistant, state: str) -> dict | None:
    """ Payload of a state signed by this Home Assistant, or None. """
    try:
        return jwt.decode(state, _data(hass)["secret"], algorithms=[JWT_ALGORITHM], options={"require": ["exp", "flow_id"]})
    except jwt.InvalidTokenError:
        return None


def _html(message: str, status: int = 200, close: bool = False) -> web.Response:
    script = "<script>window.close()</script>" if close else ""
    body = (
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Stellantis Vehicles</title></head>"
        f"<body style=\"font-family:sans-serif;padding:2em\"><p>{escape(message)}</p>{script}</body></html>"
    )
    return web.Response(text=body, status=status, content_type="text/html")


class OAuthExtensionStartView(HomeAssistantView):
    """ Signs the state for a waiting flow and redirects to the login. """

    url = OAUTH_EXTENSION_START_PATH
    name = "api:stellantis_vehicles:oauth_start"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass = request.app["hass"]
        flow_id = request.query.get("flow_id", "")
        oauth_url = _data(hass)["pending"].get(flow_id)
        if not oauth_url:
            return _html("This login link has expired. Start the setup again in Home Assistant.", 404)

        # The address the browser uses for Home Assistant: the extension opens
        # the callback in that same browser.
        redirect = f"{request.url.origin()}{OAUTH_EXTENSION_CALLBACK_PATH}"
        state = encode_state(hass, flow_id, redirect)
        raise web.HTTPFound(f"{oauth_url}&state={quote(state)}")


class OAuthExtensionCallbackView(HomeAssistantView):
    """ Receives the code from the extension and passes it to the flow. """

    url = OAUTH_EXTENSION_CALLBACK_PATH
    name = "api:stellantis_vehicles:oauth_callback"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass = request.app["hass"]
        code = request.query.get("code")
        payload = decode_state(hass, request.query.get("state", ""))
        if not code or payload is None:
            return _html("Invalid or expired login. Start the setup again in Home Assistant.", 400)
        # Only a flow that still waits on its external step takes a code; a
        # second callback for the same login, or a flow that moved on, does not.
        if payload["flow_id"] not in _data(hass)["pending"]:
            return _html("This setup is no longer waiting for a login. Start it again in Home Assistant.", 404)

        try:
            await hass.config_entries.flow.async_configure(flow_id=payload["flow_id"], user_input={FLOW_INPUT_CODE: code})
        except UnknownFlow:
            return _html("This setup is no longer open in Home Assistant. Start it again.", 404)
        except Exception as e:
            _LOGGER.error("Login through the browser extension failed: %s", e)
            return _html("Home Assistant could not use this login. Check the setup dialog in Home Assistant.", 500)

        return _html("Login complete. You can close this tab and continue in Home Assistant.", close=True)
