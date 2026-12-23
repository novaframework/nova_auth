-module(test_auth_session).

-export([get_value/2, put/3, clear/2]).

-spec get_value(binary(), binary()) -> {ok, binary()} | {error, not_found}.
get_value(SessionId, Key) ->
    case persistent_term:get({?MODULE, SessionId, Key}, undefined) of
        Bin when is_binary(Bin) -> {ok, Bin};
        _ -> {error, not_found}
    end.

-spec put(binary(), binary(), binary()) -> ok.
put(SessionId, Key, Bin) ->
    persistent_term:put({?MODULE, SessionId, Key}, Bin).

-spec clear(binary(), binary()) -> boolean().
clear(SessionId, Key) ->
    persistent_term:erase({?MODULE, SessionId, Key}).
