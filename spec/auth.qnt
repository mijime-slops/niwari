module auth {
  // Abstract model of internal/store and internal/server authentication flows.
  // The model intentionally omits Argon2id, cookies, HTTP and SQL mechanics.

  type User = str
  type Session = str

  pure val USERS = Set("admin", "alice")
  pure val SESSIONS = Set("s1", "s2")
  pure val ROLES = Set("admin", "member")
  pure val STATUSES = Set("absent", "invited", "active", "disabled")
  pure val TOKEN_STATES = Set("none", "unused", "used", "expired", "blocked")

  var userStatus: User -> str
  var userRole: User -> str
  var passwordSet: User -> bool
  var setupToken: User -> str
  var sessions: Set[Session]
  var sessionOwner: Session -> User

  action init: bool = all {
    userStatus' = USERS.mapBy(u => if (u == "admin") "active" else "absent"),
    userRole' = USERS.mapBy(u => if (u == "admin") "admin" else "member"),
    passwordSet' = USERS.mapBy(u => u == "admin"),
    setupToken' = USERS.mapBy(_ => "none"),
    sessions' = Set(),
    sessionOwner' = SESSIONS.mapBy(_ => "admin"),
  }

  action createUser(actor: User, user: User, role: str): bool = all {
    userRole.get(actor) == "admin",
    userStatus.get(actor) == "active",
    userStatus.get(user) == "absent",
    role.in(ROLES),
    userStatus' = userStatus.set(user, "invited"),
    userRole' = userRole.set(user, role),
    passwordSet' = passwordSet,
    setupToken' = setupToken,
    sessions' = sessions,
    sessionOwner' = sessionOwner,
  }

  action issueSetupToken(actor: User, user: User): bool = all {
    userRole.get(actor) == "admin",
    userStatus.get(actor) == "active",
    userStatus.get(user).in(Set("invited", "active")),
    userStatus' = userStatus,
    userRole' = userRole,
    passwordSet' = passwordSet,
    setupToken' = setupToken.set(user, "unused"),
    sessions' = sessions,
    sessionOwner' = sessionOwner,
  }

  action consumeSetupToken(user: User): bool = all {
    setupToken.get(user) == "unused",
    userStatus.get(user) != "disabled",
    userStatus' = userStatus.set(user, "active"),
    userRole' = userRole,
    passwordSet' = passwordSet.set(user, true),
    setupToken' = setupToken.set(user, "used"),
    sessions' = sessions.filter(s => sessionOwner.get(s) != user),
    sessionOwner' = sessionOwner,
  }

  action expireSetupToken(user: User): bool = all {
    setupToken.get(user) == "unused",
    userStatus' = userStatus,
    userRole' = userRole,
    passwordSet' = passwordSet,
    setupToken' = setupToken.set(user, "expired"),
    sessions' = sessions,
    sessionOwner' = sessionOwner,
  }

  action login(user: User, session: Session): bool = all {
    userStatus.get(user) == "active",
    passwordSet.get(user),
    not(sessions.contains(session)),
    userStatus' = userStatus,
    userRole' = userRole,
    passwordSet' = passwordSet,
    setupToken' = setupToken,
    sessions' = sessions.union(Set(session)),
    sessionOwner' = sessionOwner.set(session, user),
  }

  action logout(session: Session): bool = all {
    sessions.contains(session),
    userStatus' = userStatus,
    userRole' = userRole,
    passwordSet' = passwordSet,
    setupToken' = setupToken,
    sessions' = sessions.filter(s => s != session),
    sessionOwner' = sessionOwner,
  }

  action disableUser(actor: User, user: User): bool = all {
    userRole.get(actor) == "admin",
    userStatus.get(actor) == "active",
    actor != user,
    userStatus.get(user).in(Set("invited", "active")),
    userStatus' = userStatus.set(user, "disabled"),
    userRole' = userRole,
    passwordSet' = passwordSet,
    setupToken' = setupToken.set(user, if (setupToken.get(user) == "unused") "blocked" else setupToken.get(user)),
    sessions' = sessions.filter(s => sessionOwner.get(s) != user),
    sessionOwner' = sessionOwner,
  }

  action enableUser(actor: User, user: User): bool = all {
    userRole.get(actor) == "admin",
    userStatus.get(actor) == "active",
    userStatus.get(user) == "disabled",
    userStatus' = userStatus.set(user, if (passwordSet.get(user)) "active" else "invited"),
    userRole' = userRole,
    passwordSet' = passwordSet,
    setupToken' = setupToken,
    sessions' = sessions,
    sessionOwner' = sessionOwner,
  }

  action tick: bool = all {
    userStatus' = userStatus,
    userRole' = userRole,
    passwordSet' = passwordSet,
    setupToken' = setupToken,
    sessions' = sessions,
    sessionOwner' = sessionOwner,
  }

  action step: bool = {
    nondet actor = USERS.oneOf()
    nondet user = USERS.oneOf()
    nondet session = SESSIONS.oneOf()
    nondet role = ROLES.oneOf()
    any {
      createUser(actor, user, role),
      issueSetupToken(actor, user),
      consumeSetupToken(user),
      expireSetupToken(user),
      login(user, session),
      logout(session),
      disableUser(actor, user),
      enableUser(actor, user),
      tick,
    }
  }

  invariant TypeOK: bool = all {
    userStatus.keys() == USERS,
    userRole.keys() == USERS,
    passwordSet.keys() == USERS,
    setupToken.keys() == USERS,
    sessionOwner.keys() == SESSIONS,
    USERS.forall(u => userStatus.get(u).in(STATUSES)),
    USERS.forall(u => userRole.get(u).in(ROLES)),
    USERS.forall(u => setupToken.get(u).in(TOKEN_STATES)),
    sessions.forall(s => s.in(SESSIONS)),
  }

  invariant ActiveHasPassword: bool =
    USERS.forall(u => userStatus.get(u) != "active" or passwordSet.get(u))

  invariant SessionsBelongToActiveUsers: bool =
    sessions.forall(s => userStatus.get(sessionOwner.get(s)) == "active" and passwordSet.get(sessionOwner.get(s)))

  invariant DisabledUsersHaveNoSessions: bool =
    USERS.forall(u => userStatus.get(u) != "disabled" or sessions.forall(s => sessionOwner.get(s) != u))

  invariant DisabledUsersCannotUseSetupToken: bool =
    USERS.forall(u => userStatus.get(u) != "disabled" or setupToken.get(u) != "unused")

  invariant UsedTokenImpliesPassword: bool =
    USERS.forall(u => setupToken.get(u) != "used" or passwordSet.get(u))

  observation ActiveWithSession = sessions.size() > 0
  observation DisabledUser = USERS.exists(u => userStatus.get(u) == "disabled")

  run setupThenLoginTest: bool = {
    init.then(createUser("admin", "alice", "member"))
        .then(issueSetupToken("admin", "alice"))
        .then(consumeSetupToken("alice"))
        .then(login("alice", "s1"))
        .then(all {
          assert(userStatus.get("alice") == "active"),
          assert(passwordSet.get("alice")),
          assert(sessions == Set("s1")),
          userStatus' = userStatus,
          userRole' = userRole,
          passwordSet' = passwordSet,
          setupToken' = setupToken,
          sessions' = sessions,
          sessionOwner' = sessionOwner,
        })
  }

  run setupTokenSingleUseTest: bool = {
    init.then(createUser("admin", "alice", "member"))
        .then(issueSetupToken("admin", "alice"))
        .then(consumeSetupToken("alice"))
        .then(consumeSetupToken("alice").fail())
  }

  run expiredSetupTokenTest: bool = {
    init.then(createUser("admin", "alice", "member"))
        .then(issueSetupToken("admin", "alice"))
        .then(expireSetupToken("alice"))
        .then(consumeSetupToken("alice").fail())
  }

  run disabledCannotLoginTest: bool = {
    init.then(createUser("admin", "alice", "member"))
        .then(issueSetupToken("admin", "alice"))
        .then(consumeSetupToken("alice"))
        .then(login("alice", "s1"))
        .then(disableUser("admin", "alice"))
        .then(login("alice", "s2").fail())
  }

  run nonAdminCannotCreateUserTest: bool = {
    init.then(createUser("alice", "admin", "admin").fail())
  }

  run disabledAdminCannotManageUsersTest: bool = {
    init.then(createUser("admin", "alice", "admin"))
        .then(issueSetupToken("admin", "alice"))
        .then(consumeSetupToken("alice"))
        .then(disableUser("alice", "admin"))
        .then(issueSetupToken("admin", "alice").fail())
  }

  run disabledInvitedUserReturnsToInvitedTest: bool = {
    init.then(createUser("admin", "alice", "member"))
        .then(disableUser("admin", "alice"))
        .then(enableUser("admin", "alice"))
        .then(all {
          assert(userStatus.get("alice") == "invited"),
          assert(not(passwordSet.get("alice"))),
          userStatus' = userStatus,
          userRole' = userRole,
          passwordSet' = passwordSet,
          setupToken' = setupToken,
          sessions' = sessions,
          sessionOwner' = sessionOwner,
        })
  }

  run disabledUserCannotReceiveSetupTokenTest: bool = {
    init.then(createUser("admin", "alice", "member"))
        .then(disableUser("admin", "alice"))
        .then(issueSetupToken("admin", "alice").fail())
  }
}
