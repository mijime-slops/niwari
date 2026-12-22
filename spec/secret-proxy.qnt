module secret_proxy {
  // Abstract model of internal/secretproxy and the secret/approval handlers in
  // internal/server. It omits TLS, certificates, HTTP bodies, SQL, encryption
  // and actual secret values; secretVersion identifies which stored value is
  // current without ever storing the value itself.

  type User = str
  type Approval = str

  pure val USERS = Set("alice", "bob")
  pure val ADMIN = "admin"
  pure val ACTORS = Set("admin", "alice", "bob")
  // One approval slot is enough to model pending/decided requests; fresh runs
  // cover sequential requests without multiplying the checker's state space.
  pure val APPROVALS = Set("a1")
  pure val MAX_VERSION = 2

  pure val SECRET_STATES = Set("absent", "enabled", "disabled")
  pure val APPROVAL_STATES = Set("none", "waiting", "approved", "rejected", "timed_out", "canceled", "injected", "blocked")
  pure val APPROVAL_KINDS = Set("none", "once", "always")
  pure val OUTCOMES = Set("none", "injected", "denied", "pending", "passthrough", "timed_out", "canceled")
  pure val APPROVAL_MODES = Set("none", "once", "always")
  // State changes belong to the audit log; request traffic belongs to the
  // separate access log (internal/store audit_logs vs access_logs).
  pure val AUDIT_ACTIONS = Set(
    "none", "secret_register", "secret_overwrite", "secret_disable",
    "secret_enable", "secret_delete", "secret_approval_approve", "secret_approval_reject"
  )
  pure val ACCESS_ACTIONS = Set(
    "none", "secret_request", "secret_proxy_denied", "secret_proxy_passthrough"
  )

  var secretStatus: User -> str
  var secretVersion: User -> int
  var registeredByAdmin: User -> bool
  var onceGrant: User -> bool
  var approvalState: Approval -> str
  var approvalUser: Approval -> User
  var approvalKind: Approval -> str
  var approvalWasApproved: Approval -> bool
  var approvalLoadedVersion: Approval -> int
  var approvalInjectedVersion: Approval -> int
  var approvalInjectedEnabled: Approval -> bool
  var lastOutcome: str
  var lastMatchedRoute: bool
  var lastApprovalMode: str
  var lastRequestApproved: bool
  var lastInjectedEnabled: bool
  var lastAuditAction: str
  var lastLog: str
  var auditLeak: bool
  var valueExposed: bool

  def isAdmin(actor: str): bool = actor == ADMIN

  action init: bool = all {
    secretStatus' = USERS.mapBy(_ => "absent"),
    secretVersion' = USERS.mapBy(_ => 0),
    registeredByAdmin' = USERS.mapBy(_ => false),
    onceGrant' = USERS.mapBy(_ => false),
    approvalState' = APPROVALS.mapBy(_ => "none"),
    approvalUser' = APPROVALS.mapBy(_ => "alice"),
    approvalKind' = APPROVALS.mapBy(_ => "none"),
    approvalWasApproved' = APPROVALS.mapBy(_ => false),
    approvalLoadedVersion' = APPROVALS.mapBy(_ => 0),
    approvalInjectedVersion' = APPROVALS.mapBy(_ => 0),
    approvalInjectedEnabled' = APPROVALS.mapBy(_ => false),
    lastOutcome' = "none",
    lastMatchedRoute' = false,
    lastApprovalMode' = "none",
    lastRequestApproved' = false,
    lastInjectedEnabled' = false,
    lastAuditAction' = "none",
    lastLog' = "none",
    auditLeak' = false,
    valueExposed' = false,
  }

  action keepSecrets: bool = all {
    secretStatus' = secretStatus,
    secretVersion' = secretVersion,
    registeredByAdmin' = registeredByAdmin,
    onceGrant' = onceGrant,
  }

  action keepApprovals: bool = all {
    approvalState' = approvalState,
    approvalUser' = approvalUser,
    approvalKind' = approvalKind,
    approvalWasApproved' = approvalWasApproved,
    approvalLoadedVersion' = approvalLoadedVersion,
    approvalInjectedVersion' = approvalInjectedVersion,
    approvalInjectedEnabled' = approvalInjectedEnabled,
  }

  action keepOutcome: bool = all {
    lastOutcome' = lastOutcome,
    lastMatchedRoute' = lastMatchedRoute,
    lastApprovalMode' = lastApprovalMode,
    lastRequestApproved' = lastRequestApproved,
    lastInjectedEnabled' = lastInjectedEnabled,
  }

  action keepAudit: bool = all {
    lastAuditAction' = lastAuditAction,
    lastLog' = lastLog,
    auditLeak' = auditLeak,
    valueExposed' = valueExposed,
  }

  action stay: bool = all { keepSecrets, keepApprovals, keepOutcome, keepAudit }

  // Audit/access entries carry only metadata; no action sets auditLeak or
  // valueExposed. Keeping both explicit makes value-unobservability and
  // value-free auditing checkable invariants.
  action auditOnly(auditAction: str): bool = all {
    lastOutcome' = lastOutcome,
    lastMatchedRoute' = lastMatchedRoute,
    lastApprovalMode' = lastApprovalMode,
    lastRequestApproved' = lastRequestApproved,
    lastInjectedEnabled' = lastInjectedEnabled,
    lastAuditAction' = auditAction,
    lastLog' = "audit",
    auditLeak' = false,
    valueExposed' = false,
  }

  action recordRequest(outcome: str, matched: bool, mode: str, approved: bool, secretEnabled: bool, accessAction: str): bool = all {
    lastOutcome' = outcome,
    lastMatchedRoute' = matched,
    lastApprovalMode' = mode,
    lastRequestApproved' = approved,
    lastInjectedEnabled' = secretEnabled,
    lastAuditAction' = accessAction,
    lastLog' = "access",
    auditLeak' = false,
    valueExposed' = false,
  }

  // ---------- Secret storage, provenance and RBAC ----------

  // Self actions require actor == target; admin actions on another account
  // require actor == admin. Version increments on every write, including
  // overwrite, while delete keeps the monotonic version. Every write
  // invalidates once grants for that user's secret.
  action putSecret(actor: str, target: User): bool = all {
    actor.in(ACTORS),
    (actor == target or isAdmin(actor)),
    secretVersion.get(target) < MAX_VERSION,
    secretStatus' = secretStatus.set(target, "enabled"),
    secretVersion' = secretVersion.set(target, secretVersion.get(target) + 1),
    registeredByAdmin' = registeredByAdmin.set(target, actor != target),
    onceGrant' = onceGrant.set(target, false),
    keepApprovals,
    auditOnly(if (secretVersion.get(target) == 0) "secret_register" else "secret_overwrite"),
  }

  action disableSecret(actor: str, target: User): bool = all {
    actor.in(ACTORS),
    (actor == target or isAdmin(actor)),
    secretStatus.get(target) == "enabled",
    secretStatus' = secretStatus.set(target, "disabled"),
    secretVersion' = secretVersion,
    registeredByAdmin' = registeredByAdmin,
    onceGrant' = onceGrant.set(target, false),
    keepApprovals,
    auditOnly("secret_disable"),
  }

  action enableSecret(actor: str, target: User): bool = all {
    actor.in(ACTORS),
    (actor == target or isAdmin(actor)),
    secretStatus.get(target) == "disabled",
    secretStatus' = secretStatus.set(target, "enabled"),
    secretVersion' = secretVersion,
    registeredByAdmin' = registeredByAdmin,
    onceGrant' = onceGrant.set(target, false),
    keepApprovals,
    auditOnly("secret_enable"),
  }

  action deleteSecret(actor: str, target: User): bool = all {
    actor.in(ACTORS),
    (actor == target or isAdmin(actor)),
    secretStatus.get(target) != "absent",
    secretStatus' = secretStatus.set(target, "absent"),
    secretVersion' = secretVersion,
    registeredByAdmin' = registeredByAdmin,
    onceGrant' = onceGrant.set(target, false),
    keepApprovals,
    auditOnly("secret_delete"),
  }

  // ---------- Proxy route requests and approvals ----------

  action expireOnceGrant(user: User): bool = all {
    onceGrant.get(user),
    secretStatus' = secretStatus,
    secretVersion' = secretVersion,
    registeredByAdmin' = registeredByAdmin,
    onceGrant' = onceGrant.set(user, false),
    keepApprovals,
    keepOutcome,
    keepAudit,
  }

  action requestNoApproval(user: User): bool = all {
    secretStatus.get(user) == "enabled",
    keepSecrets,
    keepApprovals,
    recordRequest("injected", true, "none", true, true, "secret_request"),
  }

  // A route-matched request for a missing or disabled secret is denied before
  // approval or injection.
  action requestUnavailable(user: User): bool = all {
    secretStatus.get(user) != "enabled",
    keepSecrets,
    keepApprovals,
    recordRequest("denied", true, "none", false, false, "secret_request"),
  }

  action requestOnceGranted(user: User): bool = all {
    onceGrant.get(user),
    secretStatus.get(user) == "enabled",
    keepSecrets,
    keepApprovals,
    recordRequest("injected", true, "once", true, true, "secret_request"),
  }

  action requestOncePending(user: User, approval: Approval): bool = all {
    approvalState.get(approval) == "none",
    not(onceGrant.get(user)),
    secretStatus.get(user) == "enabled",
    keepSecrets,
    approvalState' = approvalState.set(approval, "waiting"),
    approvalUser' = approvalUser.set(approval, user),
    approvalKind' = approvalKind.set(approval, "once"),
    approvalWasApproved' = approvalWasApproved.set(approval, false),
    approvalLoadedVersion' = approvalLoadedVersion.set(approval, secretVersion.get(user)),
    approvalInjectedVersion' = approvalInjectedVersion.set(approval, 0),
    approvalInjectedEnabled' = approvalInjectedEnabled.set(approval, false),
    recordRequest("pending", true, "once", false, false, "secret_request"),
  }

  action requestAlwaysPending(user: User, approval: Approval): bool = all {
    approvalState.get(approval) == "none",
    secretStatus.get(user) == "enabled",
    keepSecrets,
    approvalState' = approvalState.set(approval, "waiting"),
    approvalUser' = approvalUser.set(approval, user),
    approvalKind' = approvalKind.set(approval, "always"),
    approvalWasApproved' = approvalWasApproved.set(approval, false),
    approvalLoadedVersion' = approvalLoadedVersion.set(approval, secretVersion.get(user)),
    approvalInjectedVersion' = approvalInjectedVersion.set(approval, 0),
    approvalInjectedEnabled' = approvalInjectedEnabled.set(approval, false),
    recordRequest("pending", true, "always", false, false, "secret_request"),
  }

  action requestUnmatched(user: User): bool = all {
    user.in(USERS),
    keepSecrets,
    keepApprovals,
    recordRequest("denied", false, "none", false, false, "secret_proxy_denied"),
  }

  action requestInvalidPath(user: User): bool = all {
    user.in(USERS),
    keepSecrets,
    keepApprovals,
    recordRequest("denied", false, "none", false, false, "secret_proxy_denied"),
  }

  action requestPassthroughAllowed(user: User): bool = all {
    user.in(USERS),
    keepSecrets,
    keepApprovals,
    recordRequest("passthrough", false, "none", false, false, "secret_proxy_passthrough"),
  }

  action requestPassthroughDenied(user: User): bool = all {
    user.in(USERS),
    keepSecrets,
    keepApprovals,
    recordRequest("denied", false, "none", false, false, "secret_proxy_denied"),
  }

  action approvePending(actor: str, approval: Approval): bool = all {
    actor.in(ACTORS),
    approvalState.get(approval) == "waiting",
    actor == ADMIN or actor == approvalUser.get(approval),
    secretStatus' = secretStatus,
    secretVersion' = secretVersion,
    registeredByAdmin' = registeredByAdmin,
    onceGrant' = if (approvalKind.get(approval) == "once") onceGrant.set(approvalUser.get(approval), true) else onceGrant,
    approvalState' = approvalState.set(approval, "approved"),
    approvalUser' = approvalUser,
    approvalKind' = approvalKind,
    approvalWasApproved' = approvalWasApproved.set(approval, true),
    approvalLoadedVersion' = approvalLoadedVersion,
    approvalInjectedVersion' = approvalInjectedVersion,
    approvalInjectedEnabled' = approvalInjectedEnabled,
    auditOnly("secret_approval_approve"),
  }

  action rejectPending(actor: str, approval: Approval): bool = all {
    actor.in(ACTORS),
    approvalState.get(approval) == "waiting",
    actor == ADMIN or actor == approvalUser.get(approval),
    keepSecrets,
    approvalState' = approvalState.set(approval, "rejected"),
    approvalUser' = approvalUser,
    approvalKind' = approvalKind,
    approvalWasApproved' = approvalWasApproved,
    approvalLoadedVersion' = approvalLoadedVersion,
    approvalInjectedVersion' = approvalInjectedVersion,
    approvalInjectedEnabled' = approvalInjectedEnabled,
    recordRequest("denied", true, approvalKind.get(approval), false, false, "secret_approval_reject"),
  }

  action timeoutPending(approval: Approval): bool = all {
    approvalState.get(approval) == "waiting",
    keepSecrets,
    approvalState' = approvalState.set(approval, "timed_out"),
    approvalUser' = approvalUser,
    approvalKind' = approvalKind,
    approvalWasApproved' = approvalWasApproved,
    approvalLoadedVersion' = approvalLoadedVersion,
    approvalInjectedVersion' = approvalInjectedVersion,
    approvalInjectedEnabled' = approvalInjectedEnabled,
    recordRequest("timed_out", true, approvalKind.get(approval), false, false, "secret_request"),
  }

  action cancelPending(approval: Approval): bool = all {
    approvalState.get(approval) == "waiting",
    keepSecrets,
    approvalState' = approvalState.set(approval, "canceled"),
    approvalUser' = approvalUser,
    approvalKind' = approvalKind,
    approvalWasApproved' = approvalWasApproved,
    approvalLoadedVersion' = approvalLoadedVersion,
    approvalInjectedVersion' = approvalInjectedVersion,
    approvalInjectedEnabled' = approvalInjectedEnabled,
    recordRequest("canceled", true, approvalKind.get(approval), false, false, "secret_request"),
  }

  // After a decision the proxy reloads the current secret row. The injected
  // version is therefore the current version, not the version loaded when
  // the request first started waiting.
  action injectApproved(approval: Approval): bool = all {
    approvalState.get(approval) == "approved",
    approvalWasApproved.get(approval),
    secretStatus.get(approvalUser.get(approval)) == "enabled",
    keepSecrets,
    approvalState' = approvalState.set(approval, "injected"),
    approvalUser' = approvalUser,
    approvalKind' = approvalKind,
    approvalWasApproved' = approvalWasApproved,
    approvalLoadedVersion' = approvalLoadedVersion,
    approvalInjectedVersion' = approvalInjectedVersion.set(approval, secretVersion.get(approvalUser.get(approval))),
    approvalInjectedEnabled' = approvalInjectedEnabled.set(approval, true),
    recordRequest("injected", true, approvalKind.get(approval), true, true, "secret_request"),
  }

  action blockApproved(approval: Approval): bool = all {
    approvalState.get(approval) == "approved",
    secretStatus.get(approvalUser.get(approval)) != "enabled",
    keepSecrets,
    approvalState' = approvalState.set(approval, "blocked"),
    approvalUser' = approvalUser,
    approvalKind' = approvalKind,
    approvalWasApproved' = approvalWasApproved,
    approvalLoadedVersion' = approvalLoadedVersion,
    approvalInjectedVersion' = approvalInjectedVersion,
    approvalInjectedEnabled' = approvalInjectedEnabled,
    recordRequest("denied", true, approvalKind.get(approval), false, false, "secret_request"),
  }

  action step: bool = {
    nondet actor = ACTORS.oneOf()
    nondet user = USERS.oneOf()
    nondet target = USERS.oneOf()
    nondet approval = APPROVALS.oneOf()
    any {
      putSecret(actor, target),
      disableSecret(actor, target),
      enableSecret(actor, target),
      deleteSecret(actor, target),
      expireOnceGrant(user),
      requestNoApproval(user),
      requestUnavailable(user),
      requestOnceGranted(user),
      requestOncePending(user, approval),
      requestAlwaysPending(user, approval),
      requestUnmatched(user),
      requestInvalidPath(user),
      requestPassthroughAllowed(user),
      requestPassthroughDenied(user),
      approvePending(actor, approval),
      rejectPending(actor, approval),
      timeoutPending(approval),
      cancelPending(approval),
      injectApproved(approval),
      blockApproved(approval),
    }
  }

  invariant TypeOK: bool = all {
    secretStatus.keys() == USERS,
    secretVersion.keys() == USERS,
    registeredByAdmin.keys() == USERS,
    onceGrant.keys() == USERS,
    approvalState.keys() == APPROVALS,
    approvalUser.keys() == APPROVALS,
    approvalKind.keys() == APPROVALS,
    approvalWasApproved.keys() == APPROVALS,
    approvalLoadedVersion.keys() == APPROVALS,
    approvalInjectedVersion.keys() == APPROVALS,
    approvalInjectedEnabled.keys() == APPROVALS,
    USERS.forall(u => secretStatus.get(u).in(SECRET_STATES)),
    USERS.forall(u => secretVersion.get(u) >= 0 and secretVersion.get(u) <= MAX_VERSION),
    APPROVALS.forall(a => approvalState.get(a).in(APPROVAL_STATES)),
    APPROVALS.forall(a => approvalUser.get(a).in(USERS)),
    APPROVALS.forall(a => approvalKind.get(a).in(APPROVAL_KINDS)),
    APPROVALS.forall(a => approvalLoadedVersion.get(a) >= 0 and approvalLoadedVersion.get(a) <= MAX_VERSION),
    APPROVALS.forall(a => approvalInjectedVersion.get(a) >= 0 and approvalInjectedVersion.get(a) <= MAX_VERSION),
    lastOutcome.in(OUTCOMES),
    lastApprovalMode.in(APPROVAL_MODES),
    ((lastLog == "none" and lastAuditAction == "none") or
      (lastLog == "audit" and lastAuditAction.in(AUDIT_ACTIONS)) or
      (lastLog == "access" and lastAuditAction.in(ACCESS_ACTIONS))),
  }

  invariant OnlyRouteMatchedRequestsInject: bool =
    lastOutcome != "injected" or lastMatchedRoute

  invariant ApprovalRequiredRoutesNeverInjectWithoutApproval: bool =
    (lastOutcome != "injected" or lastApprovalMode == "none" or lastRequestApproved) and
    APPROVALS.forall(a =>
      approvalState.get(a) != "injected" or
      (approvalWasApproved.get(a) and approvalKind.get(a).in(Set("once", "always")))
    )

  invariant DisabledSecretsNeverInject: bool =
    (lastOutcome != "injected" or lastInjectedEnabled) and
    APPROVALS.forall(a =>
      approvalState.get(a) != "injected" or approvalInjectedEnabled.get(a)
    )

  invariant InjectedSecretIsCurrentVersion: bool =
    APPROVALS.forall(a =>
      approvalState.get(a) != "injected" or
      (approvalInjectedVersion.get(a) >= approvalLoadedVersion.get(a) and
       approvalInjectedVersion.get(a) <= secretVersion.get(approvalUser.get(a)) and
       approvalInjectedVersion.get(a) > 0)
    )

  invariant OnceGrantImpliesApproval: bool =
    USERS.forall(u =>
      not(onceGrant.get(u)) or
      APPROVALS.exists(a =>
        approvalUser.get(a) == u and approvalKind.get(a) == "once" and approvalWasApproved.get(a)
      )
    )

  invariant StoredValueStateConsistent: bool =
    USERS.forall(u =>
      (secretStatus.get(u) != "enabled" or secretVersion.get(u) > 0) and
      (secretVersion.get(u) != 0 or secretStatus.get(u) == "absent")
    ) and
    APPROVALS.forall(a => approvalState.get(a) == "none" or approvalLoadedVersion.get(a) > 0)

  invariant AuditNeverContainsSecretValue: bool = not(auditLeak)

  invariant SecretValuesUnobservable: bool = not(valueExposed)

  observation PendingApprovalExists = APPROVALS.exists(a => approvalState.get(a) == "waiting")
  observation SecretEnabled = USERS.exists(u => secretStatus.get(u) == "enabled")
  observation OnceGrantActive = USERS.exists(u => onceGrant.get(u))
  observation AuditRecorded = lastLog == "audit" and lastAuditAction != "none"
  observation AccessRecorded = lastLog == "access" and lastAuditAction != "none"

  run noneRouteInjectsTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestNoApproval("alice"))
      .then(all {
        assert(lastOutcome == "injected"),
        assert(lastMatchedRoute),
        assert(lastRequestApproved),
        assert(lastInjectedEnabled),
        assert(not(auditLeak)),
        assert(not(valueExposed)),
        stay,
      })
  }

  run unmatchedRouteDeniedTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestUnmatched("alice"))
      .then(all {
        assert(lastOutcome == "denied"),
        assert(not(lastMatchedRoute)),
        assert(lastAuditAction == "secret_proxy_denied"),
        stay,
      })
  }

  run invalidPathDeniedTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestInvalidPath("alice"))
      .then(all {
        assert(lastOutcome == "denied"),
        assert(not(lastMatchedRoute)),
        assert(lastAuditAction == "secret_proxy_denied"),
        stay,
      })
  }

  run passthroughAuditTest: bool = {
    init
      .then(requestPassthroughAllowed("alice"))
      .then(all {
        assert(lastOutcome == "passthrough"),
        assert(not(lastMatchedRoute)),
        assert(lastAuditAction == "secret_proxy_passthrough"),
        stay,
      })
      .then(requestPassthroughDenied("alice"))
      .then(all {
        assert(lastOutcome == "denied"),
        assert(lastAuditAction == "secret_proxy_denied"),
        stay,
      })
  }

  run onceApprovalAndGrantTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestOncePending("alice", "a1"))
      .then(all {
        assert(approvalState.get("a1") == "waiting"),
        assert(lastOutcome == "pending"),
        stay,
      })
      .then(approvePending("admin", "a1"))
      .then(all {
        assert(approvalState.get("a1") == "approved"),
        assert(onceGrant.get("alice")),
        stay,
      })
      .then(injectApproved("a1"))
      .then(requestOnceGranted("alice"))
      .then(all {
        assert(approvalState.get("a1") == "injected"),
        assert(approvalInjectedVersion.get("a1") == secretVersion.get("alice")),
        assert(lastOutcome == "injected"),
        assert(lastMatchedRoute),
        assert(lastRequestApproved),
        stay,
      })
  }

  run alwaysRequiresDecisionTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestAlwaysPending("alice", "a1"))
      .then(approvePending("alice", "a1"))
      .then(all {
        assert(approvalState.get("a1") == "approved"),
        assert(not(onceGrant.get("alice"))),
        stay,
      })
      .then(injectApproved("a1"))
      .then(all {
        assert(approvalState.get("a1") == "injected"),
        assert(not(onceGrant.get("alice"))),
        assert(lastOutcome == "injected"),
        assert(lastMatchedRoute),
        assert(lastRequestApproved),
        stay,
      })
      .then(requestOnceGranted("alice").fail())
  }

  run overwriteWhilePendingReloadsTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestOncePending("alice", "a1"))
      .then(putSecret("admin", "alice"))
      .then(all {
        assert(secretVersion.get("alice") == 2),
        assert(approvalLoadedVersion.get("a1") == 1),
        stay,
      })
      .then(approvePending("admin", "a1"))
      .then(injectApproved("a1"))
      .then(all {
        assert(approvalState.get("a1") == "injected"),
        assert(approvalInjectedVersion.get("a1") == 2),
        assert(approvalInjectedVersion.get("a1") != approvalLoadedVersion.get("a1")),
        assert(lastOutcome == "injected"),
        stay,
      })
  }

  run deleteWhilePendingBlocksTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestAlwaysPending("alice", "a1"))
      .then(deleteSecret("alice", "alice"))
      .then(approvePending("admin", "a1"))
      .then(blockApproved("a1"))
      .then(all {
        assert(approvalState.get("a1") == "blocked"),
        assert(approvalWasApproved.get("a1")),
        assert(not(approvalInjectedEnabled.get("a1"))),
        assert(lastOutcome == "denied"),
        assert(not(lastInjectedEnabled)),
        stay,
      })
  }

  run invalidateOverwriteTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestOncePending("alice", "a1"))
      .then(approvePending("admin", "a1"))
      .then(injectApproved("a1"))
      .then(all {
        assert(onceGrant.get("alice")),
        stay,
      })
      .then(putSecret("alice", "alice"))
      .then(all {
        assert(not(onceGrant.get("alice"))),
        stay,
      })
      .then(requestOnceGranted("alice").fail())
  }

  run invalidateDisableTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestOncePending("alice", "a1"))
      .then(approvePending("admin", "a1"))
      .then(injectApproved("a1"))
      .then(all {
        assert(onceGrant.get("alice")),
        stay,
      })
      .then(disableSecret("alice", "alice"))
      .then(all {
        assert(not(onceGrant.get("alice"))),
        stay,
      })
  }

  run invalidateEnableTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestOncePending("alice", "a1"))
      .then(disableSecret("alice", "alice"))
      .then(approvePending("admin", "a1"))
      .then(all {
        assert(approvalState.get("a1") == "approved"),
        assert(onceGrant.get("alice")),
        stay,
      })
      // Admin approval happened while disabled; enabling again invalidates
      // the once grant before any injection can use it.
      .then(enableSecret("alice", "alice"))
      .then(all {
        assert(not(onceGrant.get("alice"))),
        stay,
      })
      .then(requestOnceGranted("alice").fail())
  }

  run disabledSecretNeverInjectsTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(disableSecret("alice", "alice"))
      .then(requestUnavailable("alice"))
      .then(all {
        assert(lastOutcome == "denied"),
        assert(lastMatchedRoute),
        assert(not(lastInjectedEnabled)),
        stay,
      })
      .then(requestNoApproval("alice").fail())
  }

  run approvalPermissionDeniedTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestAlwaysPending("alice", "a1"))
      .then(approvePending("bob", "a1").fail())
  }

  run timeoutTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestOncePending("alice", "a1"))
      .then(timeoutPending("a1"))
      .then(all {
        assert(approvalState.get("a1") == "timed_out"),
        assert(lastOutcome == "timed_out"),
        assert(not(lastInjectedEnabled)),
        stay,
      })
  }

  run rejectTest: bool = {
    init
      .then(putSecret("alice", "alice"))
      .then(requestAlwaysPending("alice", "a1"))
      .then(rejectPending("admin", "a1"))
      .then(all {
        assert(approvalState.get("a1") == "rejected"),
        assert(not(approvalWasApproved.get("a1"))),
        assert(lastOutcome == "denied"),
        assert(not(lastRequestApproved)),
        stay,
      })
  }
}
