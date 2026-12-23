-module(nova_auth_rate_limit_SUITE).
-behaviour(ct_suite).
-include_lib("stdlib/include/assert.hrl").

-export([
    all/0,
    groups/0,
    init_per_suite/1,
    end_per_suite/1
]).
-export([
    init_returns_defaults/1,
    seki_limiter_created/1,
    deny_stops_with_state/1
]).

all() ->
    [{group, rate_limit_tests}].

groups() ->
    [
        {rate_limit_tests, [], [
            init_returns_defaults,
            seki_limiter_created,
            deny_stops_with_state
        ]}
    ].

init_per_suite(Config) ->
    {ok, _} = application:ensure_all_started(seki),
    Config.

end_per_suite(_Config) ->
    ok.

init_returns_defaults(_Config) ->
    {ok, State} = nova_auth_rate_limit:init(),
    ?assertEqual(10, maps:get(limit, State)),
    ?assertEqual(60000, maps:get(window, State)),
    ?assertEqual(sliding_window, maps:get(algorithm, State)).

seki_limiter_created(_Config) ->
    %% Verify seki:check works after the limiter is created
    LimiterName = test_auth_limiter,
    ok = seki:new_limiter(LimiterName, #{
        algorithm => sliding_window,
        limit => 3,
        window => 60000
    }),
    {allow, #{remaining := 2}} = seki:check(LimiterName, {127, 0, 0, 1}),
    {allow, #{remaining := 1}} = seki:check(LimiterName, {127, 0, 0, 1}),
    {allow, #{remaining := 0}} = seki:check(LimiterName, {127, 0, 0, 1}),
    {deny, #{retry_after := _}} = seki:check(LimiterName, {127, 0, 0, 1}),
    seki:delete_limiter(LimiterName).

deny_stops_with_state(_Config) ->
    Opts = #{
        limiter => test_deny_limiter,
        limit => 1,
        window => 60000,
        algorithm => sliding_window,
        key_fun => fun(_) -> deny_key end
    },
    Req = nova_auth_test_typing:ill_typed(#{method => ~"GET", pid => self(), streamid => 1}),
    ?assertMatch({ok, _, Opts}, nova_auth_rate_limit:pre_request(Req, #{}, Opts, undefined)),
    ?assertMatch(
        {stop, #{has_sent_resp := true}, Opts},
        nova_auth_rate_limit:pre_request(Req, #{}, Opts, undefined)
    ),
    receive
        {{_, 1}, {response, 429, #{~"retry-after" := _}, _}} -> ok
    after 1000 -> ct:fail(no_429)
    end,
    seki:delete_limiter(test_deny_limiter).
