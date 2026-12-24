-module(nova_auth_actor).
-moduledoc ~"""
Generic session actor storage. Stores and retrieves actor maps from
Nova's ETS session. Both password auth and OIDC write here, providing
a unified downstream experience for security callbacks and policies.
""".

-export([store/2, fetch/1, delete/1, session_key/0]).

-define(SESSION_KEY, ~"nova_auth_actor").

-doc "Store an actor map in the Nova session.".
-spec store(cowboy_req:req(), nova_auth:actor()) -> ok | {error, atom()}.
store(Req, Actor) when is_map(Actor) ->
    nova_session:set(Req, ?SESSION_KEY, term_to_binary(Actor)).

-doc "Fetch the actor map from the Nova session.".
-spec fetch(cowboy_req:req()) -> {ok, nova_auth:actor()} | {error, not_found}.
fetch(Req) ->
    case nova_session:get(Req, ?SESSION_KEY) of
        {ok, Bin} when is_binary(Bin) ->
            try binary_to_term(Bin, [safe]) of
                Term -> decode(Term)
            catch
                error:badarg -> {error, not_found}
            end;
        _ ->
            {error, not_found}
    end.

-spec decode(dynamic()) -> {ok, nova_auth:actor()} | {error, not_found}.
decode(#{id := Id, provider := Provider} = Actor) when
    (is_binary(Id) orelse is_integer(Id)), is_atom(Provider)
->
    {ok, Actor};
decode(_) ->
    {error, not_found}.

-doc "Clear the actor from the Nova session.".
-spec delete(cowboy_req:req()) -> {ok, cowboy_req:req()} | {error, atom()}.
delete(Req) ->
    nova_session:delete(Req, ?SESSION_KEY).

-doc "Return the session key used for actor storage.".
-spec session_key() -> binary().
session_key() ->
    ?SESSION_KEY.
