module instances {
  // Abstract model of internal/manager and the instances table.
  // The Go implementation has one instance per user and service; this model
  // abstracts one slot per user with the service fixed to opencode. Time is bounded for model checking.

  type User = str
  type InstanceState = str

  pure val USERS = Set("alice", "bob")
  pure val STATES = Set("missing", "provisioning", "running", "stopping", "stopped", "failed")
  pure val IDLE_TIMEOUT = 3

  var instanceState: User -> InstanceState
  var activeConnections: User -> int
  var idleTicks: User -> int
  var instanceOwner: User -> User
  var serviceID: User -> str

  action init: bool = all {
    instanceState' = USERS.mapBy(_ => "missing"),
    activeConnections' = USERS.mapBy(_ => 0),
    idleTicks' = USERS.mapBy(_ => 0),
    instanceOwner' = USERS.mapBy(u => u),
    serviceID' = USERS.mapBy(_ => "opencode"),
  }

  action acquire(user: User): bool = all {
    instanceState.get(user).in(Set("missing", "stopped", "failed")),
    activeConnections' = activeConnections.set(user, activeConnections.get(user) + 1),
    idleTicks' = idleTicks.set(user, 0),
    instanceState' = instanceState.set(user, "running"),
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action attachRunning(user: User): bool = all {
    instanceState.get(user) == "running",
    activeConnections' = activeConnections.set(user, activeConnections.get(user) + 1),
    idleTicks' = idleTicks.set(user, 0),
    instanceState' = instanceState,
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action release(user: User): bool = all {
    activeConnections.get(user) > 0,
    activeConnections' = activeConnections.set(user, activeConnections.get(user) - 1),
    idleTicks' = idleTicks.set(user, 0),
    instanceState' = instanceState,
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action tick: bool = all {
    activeConnections' = activeConnections,
    idleTicks' = USERS.mapBy(u =>
      if (instanceState.get(u) == "running" and activeConnections.get(u) == 0 and idleTicks.get(u) < IDLE_TIMEOUT) {
        idleTicks.get(u) + 1
      } else {
        idleTicks.get(u)
      }
    ),
    instanceState' = instanceState,
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action idleStop(user: User): bool = all {
    instanceState.get(user) == "running",
    activeConnections.get(user) == 0,
    idleTicks.get(user) >= IDLE_TIMEOUT,
    instanceState' = instanceState.set(user, "stopped"),
    activeConnections' = activeConnections,
    idleTicks' = idleTicks.set(user, 0),
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action adminStop(user: User): bool = all {
    instanceState.get(user) == "running",
    activeConnections.get(user) == 0,
    instanceState' = instanceState.set(user, "stopped"),
    activeConnections' = activeConnections,
    idleTicks' = idleTicks.set(user, 0),
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action failInstance(user: User): bool = all {
    instanceState.get(user).in(Set("provisioning", "running")),
    activeConnections.get(user) == 0,
    instanceState' = instanceState.set(user, "failed"),
    activeConnections' = activeConnections,
    idleTicks' = idleTicks.set(user, 0),
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action deleteInstance(user: User): bool = all {
    activeConnections.get(user) == 0,
    instanceState' = instanceState.set(user, "missing"),
    activeConnections' = activeConnections,
    idleTicks' = idleTicks.set(user, 0),
    instanceOwner' = instanceOwner,
    serviceID' = serviceID,
  }

  action step: bool = {
    nondet user = USERS.oneOf()
    any {
      acquire(user),
      attachRunning(user),
      release(user),
      tick,
      idleStop(user),
      adminStop(user),
      failInstance(user),
      deleteInstance(user),
    }
  }

  invariant TypeOK: bool = all {
    instanceState.keys() == USERS,
    activeConnections.keys() == USERS,
    idleTicks.keys() == USERS,
    instanceOwner.keys() == USERS,
    serviceID.keys() == USERS,
    USERS.forall(u => instanceState.get(u).in(STATES)),
    USERS.forall(u => activeConnections.get(u) >= 0),
    USERS.forall(u => idleTicks.get(u).in(0.to(IDLE_TIMEOUT))),
    USERS.forall(u => instanceOwner.get(u) == u),
    USERS.forall(u => serviceID.get(u) == "opencode"),
  }

  invariant ActiveConnectionsRequireRunning: bool =
    USERS.forall(u => activeConnections.get(u) == 0 or instanceState.get(u) == "running")

  invariant NonRunningHasNoConnections: bool =
    USERS.forall(u => instanceState.get(u) == "running" or activeConnections.get(u) == 0)

  invariant ActiveConnectionsResetIdleTimer: bool =
    USERS.forall(u => activeConnections.get(u) == 0 or idleTicks.get(u) == 0)

  invariant OneInstancePerUser: bool =
    USERS.forall(u => instanceOwner.get(u) == u and serviceID.get(u) == "opencode")

  observation RunningInstance = USERS.exists(u => instanceState.get(u) == "running")
  observation StoppedInstance = USERS.exists(u => instanceState.get(u) == "stopped")

  run acquireReleaseTest: bool = {
    init.then(acquire("alice"))
        .then(all {
          assert(instanceState.get("alice") == "running"),
          instanceState' = instanceState,
          activeConnections' = activeConnections,
          idleTicks' = idleTicks,
          instanceOwner' = instanceOwner,
          serviceID' = serviceID,
        })
        .then(release("alice"))
        .then(all {
          assert(activeConnections.get("alice") == 0),
          instanceState' = instanceState,
          activeConnections' = activeConnections,
          idleTicks' = idleTicks,
          instanceOwner' = instanceOwner,
          serviceID' = serviceID,
        })
  }

  run idleStopTest: bool = {
    init.then(acquire("alice"))
        .then(release("alice"))
        .then(tick)
        .then(tick)
        .then(tick)
        .then(idleStop("alice"))
        .then(all {
          assert(instanceState.get("alice") == "stopped"),
          instanceState' = instanceState,
          activeConnections' = activeConnections,
          idleTicks' = idleTicks,
          instanceOwner' = instanceOwner,
          serviceID' = serviceID,
        })
  }

  run activeConnectionBlocksIdleStopTest: bool = {
    init.then(acquire("alice"))
        .then(idleStop("alice").fail())
  }

  run deleteWithActiveConnectionFailsTest: bool = {
    init.then(acquire("alice"))
        .then(deleteInstance("alice").fail())
  }
}
