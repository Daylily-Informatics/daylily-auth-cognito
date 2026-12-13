"""Service wiring. Use synchronous FastAPI routes for the blocking provider and store calls."""

from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import RedirectResponse

from daylily_auth_cognito.browser import Login
from daylily_auth_cognito.errors import AuthError
from daylily_auth_cognito.sessions import SessionProfile
from daylily_auth_cognito.web import Browser, auth_error


def _session_app(web: Browser, require_csrf) -> FastAPI:
    """Common routes for either explicitly selected session backend."""
    app = FastAPI()
    app.add_exception_handler(AuthError, auth_error)

    @app.get("/me")
    def profile(request: Request):
        current = web.current(request)
        return {"subject": current.identity.subject}

    @app.post("/renew", dependencies=[Depends(require_csrf)])
    def renew(request: Request):
        response = Response(status_code=204)
        web.renew(request, response)
        return response

    @app.post("/logout", dependencies=[Depends(require_csrf)])
    def logout(request: Request):
        response = Response(status_code=204)
        web.logout(request, response)
        return response

    return app


def direct_app(web: Browser, flow: Login, require_csrf) -> FastAPI:
    app = _session_app(web, require_csrf)

    @app.get("/login")
    def start():
        return web.start(flow, return_path="/me")

    @app.get("/callback")
    def finish(request: Request):
        return web.finish(request, flow)

    return app


def broker_app(web: Browser, redeem_bound_handoff, require_csrf) -> FastAPI:
    app = _session_app(web, require_csrf)

    @app.get("/broker/callback")
    def redeem(request: Request):
        # The service checks browser binding and redeems a one-use code with the broker.
        # Return a Subject or SessionProfile only after checking destination, purpose and eligibility.
        result = redeem_bound_handoff(request)
        response = RedirectResponse("/me", status_code=303, headers={"Referrer-Policy": "no-referrer"})
        if isinstance(result, SessionProfile):
            web.establish(request, response, result.subject, context=result.context, valid_until=result.valid_until)
        else:
            web.establish(request, response, result)
        return response

    return app
