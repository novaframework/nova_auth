-module(test_auth_claims).

-export([mapping/1]).

mapping(#{~"sub" := Sub, ~"role" := Role}) ->
    #{id => Sub, role => binary_to_atom(Role)}.
