-module(nova_auth_policy).
-moduledoc ~"""
Policy helpers for nova_resource authorization. Returns policy maps with
condition functions that can be evaluated against an actor and context.
""".

-include_lib("kura/include/kura.hrl").

-export([
    allow_authenticated/0,
    allow_role/1,
    allow_claim/2,
    allow_owner/1,
    deny_all/0
]).

-doc """
Policy map evaluated by `nova_resource`.

`action` is the action the policy applies to; every helper here uses `'_'`
(any action). `condition` is called as `Condition(Actor, Extra)` and returns
a boolean, except that `allow_owner/1` returns a `kura_query` filter fun when
`Extra` has no `record` (reads).
""".
-type policy() :: #{
    action := atom(),
    condition := fun(
        (map() | undefined, map()) -> boolean() | fun((#kura_query{}) -> #kura_query{})
    )
}.

-doc "Allow any authenticated (non-undefined) actor.".
-spec allow_authenticated() -> policy().
allow_authenticated() ->
    #{
        action => '_',
        condition => fun(Actor, _Extra) -> Actor =/= undefined end
    }.

-doc "Allow actors whose `role` field matches one of the given roles. Denies a missing (`undefined`) actor.".
-spec allow_role(atom() | [atom()]) -> policy().
allow_role(Role) when is_atom(Role) ->
    allow_role([Role]);
allow_role(Roles) when is_list(Roles) ->
    #{
        action => '_',
        condition => fun
            (undefined, _Extra) ->
                false;
            (Actor, _Extra) ->
                UserRole = maps:get(role, Actor, undefined),
                lists:member(UserRole, Roles)
        end
    }.

-doc """
Allow actors who have a specific claim value. Works with both single-valued
and list-valued claims (e.g., Authentik groups mapped to roles). Denies a
missing (`undefined`) actor.

```
allow_claim(roles, admin)
allow_claim(roles, [admin, editor])
```
""".
-spec allow_claim(atom(), term() | [term()]) -> policy().
allow_claim(ClaimKey, Value) when not is_list(Value) ->
    allow_claim(ClaimKey, [Value]);
allow_claim(ClaimKey, Values) when is_list(Values) ->
    #{
        action => '_',
        condition => fun
            (undefined, _Extra) ->
                false;
            (Actor, _Extra) ->
                case maps:get(ClaimKey, Actor, undefined) of
                    undefined ->
                        false;
                    ActorValue when is_list(ActorValue) ->
                        lists:any(fun(V) -> lists:member(V, ActorValue) end, Values);
                    ActorValue ->
                        lists:member(ActorValue, Values)
                end
        end
    }.

-doc """
Allow actors who own the record (actor id matches the owner field).

With a `record` in `Extra` the condition compares its owner field with the
actor's `id`. Without one, as for reads, it returns a `kura_query` filter
fun that restricts the query to the actor's rows. Denies a missing
(`undefined`) actor.
""".
-spec allow_owner(atom()) -> policy().
allow_owner(OwnerField) ->
    #{
        action => '_',
        condition => fun
            (undefined, _Extra) ->
                false;
            (Actor, #{record := Record}) ->
                maps:get(OwnerField, Record, undefined) =:= maps:get(id, Actor);
            (Actor, _Extra) ->
                UserId = maps:get(id, Actor),
                fun(Query) ->
                    kura_query:where(Query, {OwnerField, UserId})
                end
        end
    }.

-doc "Deny all actors unconditionally.".
-spec deny_all() -> policy().
deny_all() ->
    #{
        action => '_',
        condition => fun(_Actor, _Extra) -> false end
    }.
