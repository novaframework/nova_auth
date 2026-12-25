-module(nova_auth_app).
-moduledoc ~"""
OTP application callback for nova_auth. Starts the top-level supervisor.
""".
-behaviour(application).

-export([start/2, stop/1]).

-doc false.
start(_StartType, _StartArgs) ->
    nova_auth_sup:start_link().

-doc false.
stop(_State) ->
    ok.
