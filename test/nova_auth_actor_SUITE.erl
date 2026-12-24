-module(nova_auth_actor_SUITE).
-behaviour(ct_suite).
-include_lib("stdlib/include/assert.hrl").

-export([all/0, init_per_testcase/2, end_per_testcase/2]).
-export([fetch_actor/1, fetch_non_actor/1, fetch_missing/1, fetch_unknown_atom/1, fetch_garbage/1]).

all() ->
    [fetch_actor, fetch_non_actor, fetch_missing, fetch_unknown_atom, fetch_garbage].

init_per_testcase(_Case, Config) ->
    application:set_env(nova, session_manager, test_auth_session),
    Config.

end_per_testcase(_Case, _Config) ->
    application:unset_env(nova, session_manager),
    test_auth_session:clear(~"sid", nova_auth_actor:session_key()),
    ok.

fetch_actor(_Config) ->
    Actor = #{id => ~"u1", provider => password, email => ~"a@example.com"},
    store(term_to_binary(Actor)),
    ?assertEqual({ok, Actor}, nova_auth_actor:fetch(req())).

fetch_non_actor(_Config) ->
    store(term_to_binary(not_an_actor)),
    ?assertEqual({error, not_found}, nova_auth_actor:fetch(req())),
    store(term_to_binary(#{id => 1})),
    ?assertEqual({error, not_found}, nova_auth_actor:fetch(req())).

fetch_missing(_Config) ->
    ?assertEqual({error, not_found}, nova_auth_actor:fetch(req())).

fetch_unknown_atom(_Config) ->
    Name = ~"nova_auth_actor_suite_never_created_atom",
    store(<<131, 119, (byte_size(Name)), Name/binary>>),
    ?assertEqual({error, not_found}, nova_auth_actor:fetch(req())),
    ?assertError(badarg, binary_to_existing_atom(Name)).

fetch_garbage(_Config) ->
    store(~"not a term"),
    ?assertEqual({error, not_found}, nova_auth_actor:fetch(req())).

req() ->
    #{nova_session_id => ~"sid"}.

store(Bin) ->
    test_auth_session:put(~"sid", nova_auth_actor:session_key(), Bin).
