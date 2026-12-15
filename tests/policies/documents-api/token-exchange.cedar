// documents-api decides who may exchange a user's token for a documents-api token.
// principal: the requester (an agent); resource: documents-api itself; context.user: the user of the token.
@id("planner-exchange-for-readers")
permit (
  principal is Keycloak::Client,
  action == Keycloak::Action::"token-exchange",
  resource is Keycloak::Client
)
when {
  principal.clientId == "spiffe://example.org/ns/agents/sa/planner-agent" && // only the planner agent
  context has user &&                                                        // for a user's token
  context.user in Keycloak::Role::"document-reader"                          // who may read documents
};
