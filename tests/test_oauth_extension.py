"""Login through the browser extension: the start and callback views drive the config flow."""
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.setup import async_setup_component

from custom_components.stellantis_vehicles.const import DOMAIN
from custom_components.stellantis_vehicles.client.psa.client import StellantisOauth
from custom_components.stellantis_vehicles.oauth_extension import (
    OAUTH_EXTENSION_CALLBACK_PATH,
    decode_state,
    encode_state
)

TOKEN = {"access_token": "access", "refresh_token": "refresh", "expires_in": 3600}


@pytest.fixture
async def http(hass):
    async def integration_setup(hass, config):
        return True

    with patch("custom_components.stellantis_vehicles.async_setup", integration_setup):
        assert await async_setup_component(hass, "http", {})
        hass.config.components.update({"frontend", "webhook"})
        yield


async def _start_flow(hass):
    """ A first setup for MyPeugeot NL that waits on the extension step. """
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"mobile_app": "MyPeugeot"})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"country_code": "NL"})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"oauth_manual_mode": False, "oauth_extension_mode": True})
    assert result["type"] is FlowResultType.EXTERNAL_STEP
    assert result["step_id"] == "oauth_extension"
    return result


async def _login(client, start_url):
    """ What the browser and the extension do: follow the start view, return the state. """
    resp = await client.get(start_url, allow_redirects=False)
    assert resp.status == 302
    location = resp.headers["Location"]
    assert location.startswith("https://idpcvs.peugeot.com/am/oauth2/authorize?")
    assert "redirect_uri=mymap://oauth2redirect/nl" in location
    return parse_qs(urlsplit(location).query)["state"][0]


async def test_extension_login_completes_the_flow(hass, http, hass_client_no_auth):
    result = await _start_flow(hass)
    client = await hass_client_no_auth()

    state = await _login(client, result["url"])
    payload = decode_state(hass, state)
    assert payload["flow_id"] == result["flow_id"]
    assert urlsplit(payload["redirect"]).path == OAUTH_EXTENSION_CALLBACK_PATH

    with patch.object(StellantisOauth, "get_access_token", return_value=TOKEN) as get_token:
        resp = await client.get(OAUTH_EXTENSION_CALLBACK_PATH, params={"code": "the-code", "state": state})
        assert resp.status == 200
        assert "Login complete" in await resp.text()

        result = await hass.config_entries.flow.async_configure(result["flow_id"])

    get_token.assert_called_once()
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "get_access_token"

    # The code is single use: a second callback for the same login is refused.
    resp = await client.get(OAUTH_EXTENSION_CALLBACK_PATH, params={"code": "the-code", "state": state})
    assert resp.status == 404


async def test_callback_refuses_a_state_not_signed_here(hass, http, hass_client_no_auth):
    result = await _start_flow(hass)
    client = await hass_client_no_auth()

    with patch("custom_components.stellantis_vehicles.oauth_extension._data", return_value={"secret": "f" * 64, "pending": {}, "views": True}):
        forged = encode_state(hass, result["flow_id"], "http://example.com" + OAUTH_EXTENSION_CALLBACK_PATH)

    resp = await client.get(OAUTH_EXTENSION_CALLBACK_PATH, params={"code": "the-code", "state": forged})
    assert resp.status == 400
    result = hass.config_entries.flow.async_get(result["flow_id"])
    assert result["step_id"] == "oauth_extension"


async def test_closed_flow_disables_its_login_link(hass, http, hass_client_no_auth):
    result = await _start_flow(hass)
    client = await hass_client_no_auth()

    hass.config_entries.flow.async_abort(result["flow_id"])

    resp = await client.get(result["url"], allow_redirects=False)
    assert resp.status == 404
