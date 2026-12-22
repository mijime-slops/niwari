module deploy {
  // Abstract model of internal/deployer and internal/server deploy approval,
  // job execution, rollback and generation bookkeeping. It omits git, process
  // execution, systemd, HTTP, SQL and file persistence.

  type Service = str
  type Job = str
  type Request = str
  type Commit = str

  pure val SERVICES = Set("api", "web")
  pure val JOBS = Set("j1", "j2")
  pure val REQUESTS = Set("q1", "q2")
  pure val COMMITS = Set("c0", "c1", "c2")
  pure val ACTORS = Set("admin", "alice")

  pure val REQUEST_STATES = Set("none", "pending", "approving", "approved", "rejected")
  pure val JOB_STATES = Set("none", "queued", "merged", "tested", "built", "injected", "restarted", "healthy", "rolling_back", "rolled_back", "succeeded", "failed")
  pure val JOB_OPS = Set("none", "deploy", "rollback")
  pure val ACTIVE_JOB_STATES = Set("queued", "merged", "tested", "built", "injected", "restarted", "healthy", "rolling_back")
  pure val SELF_UPDATE_STATES = Set("idle", "updating", "succeeded", "failed")

  // Each job slot represents one concrete branch tip, so a slot can be used
  // at most once and test assertions on commits stay deterministic.
  pure val JOB_COMMIT: Job -> Commit = Map("j1" -> "c1", "j2" -> "c2")

  var reqStatus: Request -> str
  var reqService: Request -> str
  var reqBranch: Request -> str
  var reqJob: Request -> str
  var jobStatus: Job -> str
  var jobOp: Job -> str
  var jobService: Job -> str
  var jobPrev: Job -> str
  var jobCommit: Job -> str
  var jobHealthPassed: Job -> bool
  var mainCommit: Service -> str
  var genCurrent: Service -> str
  var genPrevious: Service -> str
  var commitHealthy: Commit -> bool
  var selfUpdateState: str

  def isAdmin(actor: str): bool = actor == "admin"
  def repoOf(service: str): str = if (service == "api") "repo-a" else "repo-b"
  def jobActive(job: Job): bool = jobStatus.get(job).in(ACTIVE_JOB_STATES)
  def serviceHasActiveJob(service: str): bool =
    JOBS.exists(j => jobActive(j) and jobService.get(j) == service)
  def repoHasActiveJob(repo: str): bool =
    JOBS.exists(j => jobActive(j) and jobService.get(j).in(SERVICES) and repoOf(jobService.get(j)) == repo)
  def noActiveJobs: bool =
    JOBS.forall(j => not(jobActive(j)))

  action init: bool = all {
    reqStatus' = REQUESTS.mapBy(_ => "none"),
    reqService' = REQUESTS.mapBy(_ => "none"),
    reqBranch' = REQUESTS.mapBy(_ => "none"),
    reqJob' = REQUESTS.mapBy(_ => "none"),
    jobStatus' = JOBS.mapBy(_ => "none"),
    jobOp' = JOBS.mapBy(_ => "none"),
    jobService' = JOBS.mapBy(_ => "none"),
    jobPrev' = JOBS.mapBy(_ => "none"),
    jobCommit' = JOBS.mapBy(_ => "none"),
    jobHealthPassed' = JOBS.mapBy(_ => false),
    mainCommit' = SERVICES.mapBy(_ => "c0"),
    genCurrent' = SERVICES.mapBy(_ => "c0"),
    genPrevious' = SERVICES.mapBy(_ => "none"),
    commitHealthy' = COMMITS.mapBy(c => c == "c0"),
    selfUpdateState' = "idle",
  }

  action keepRequests: bool = all {
    reqStatus' = reqStatus,
    reqService' = reqService,
    reqBranch' = reqBranch,
    reqJob' = reqJob,
  }

  action keepJobs: bool = all {
    jobStatus' = jobStatus,
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
  }

  action keepRepo: bool = all {
    mainCommit' = mainCommit,
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action stay: bool = all { keepRequests, keepJobs, keepRepo }

  action createRequest(actor: str, req: Request, service: str): bool = all {
    actor.in(ACTORS),
    reqStatus.get(req) == "none",
    service.in(SERVICES),
    reqStatus' = reqStatus.set(req, "pending"),
    reqService' = reqService.set(req, service),
    reqBranch' = reqBranch.set(req, "feature"),
    reqJob' = reqJob,
    keepJobs,
    keepRepo,
  }

  // Claiming pending -> approving is atomic in the store, so a second admin
  // cannot also claim the same request.
  action claimRequest(actor: str, req: Request): bool = all {
    isAdmin(actor),
    reqStatus.get(req) == "pending",
    reqStatus' = reqStatus.set(req, "approving"),
    reqService' = reqService,
    reqBranch' = reqBranch,
    reqJob' = reqJob,
    keepJobs,
    keepRepo,
  }

  // If starting the deployer call fails (for example the service is busy),
  // the claimed request is released back to pending for a later approval.
  action releaseClaim(req: Request): bool = all {
    reqStatus.get(req) == "approving",
    reqStatus' = reqStatus.set(req, "pending"),
    reqService' = reqService,
    reqBranch' = reqBranch,
    reqJob' = reqJob,
    keepJobs,
    keepRepo,
  }

  action rejectRequest(actor: str, req: Request): bool = all {
    isAdmin(actor),
    reqStatus.get(req) == "pending",
    reqStatus' = reqStatus.set(req, "rejected"),
    reqService' = reqService,
    reqBranch' = reqBranch,
    reqJob' = reqJob,
    keepJobs,
    keepRepo,
  }

  action startDeployJob(req: Request, job: Job): bool = all {
    reqStatus.get(req) == "approving",
    reqJob.get(req) == "none",
    reqService.get(req).in(SERVICES),
    reqBranch.get(req) == "feature",
    jobStatus.get(job) == "none",
    not(serviceHasActiveJob(reqService.get(req))),
    not(repoHasActiveJob(repoOf(reqService.get(req)))),
    selfUpdateState != "updating",
    mainCommit.get(reqService.get(req)) == genCurrent.get(reqService.get(req)),
    reqStatus' = reqStatus.set(req, "approved"),
    reqService' = reqService,
    reqBranch' = reqBranch,
    reqJob' = reqJob.set(req, job),
    jobStatus' = jobStatus.set(job, "queued"),
    jobOp' = jobOp.set(job, "deploy"),
    jobService' = jobService.set(job, reqService.get(req)),
    jobPrev' = jobPrev.set(job, mainCommit.get(reqService.get(req))),
    jobCommit' = jobCommit.set(job, "none"),
    jobHealthPassed' = jobHealthPassed.set(job, false),
    mainCommit' = mainCommit,
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  // Merge conflict (or validation failure before merge) aborts without moving
  // the target branch and marks the job failed.
  action mergeConflict(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "queued",
    jobStatus' = jobStatus.set(job, "failed"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    keepRepo,
  }

  action mergeSucceeds(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "queued",
    JOB_COMMIT.get(job) != jobPrev.get(job),
    jobStatus' = jobStatus.set(job, "merged"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit.set(job, JOB_COMMIT.get(job)),
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit.set(jobService.get(job), JOB_COMMIT.get(job)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action testPasses(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "merged",
    jobStatus' = jobStatus.set(job, "tested"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    keepRepo,
  }

  // Test, build and injection failures restore the target branch to the
  // pre-deploy commit and never reach restart or record a generation.
  action testFails(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "merged",
    jobStatus' = jobStatus.set(job, "failed"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit.set(jobService.get(job), jobPrev.get(job)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action buildPasses(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "tested",
    jobStatus' = jobStatus.set(job, "built"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    keepRepo,
  }

  action buildFails(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "tested",
    jobStatus' = jobStatus.set(job, "failed"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit.set(jobService.get(job), jobPrev.get(job)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action injectPasses(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "built",
    jobStatus' = jobStatus.set(job, "injected"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    keepRepo,
  }

  action injectFails(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "built",
    jobStatus' = jobStatus.set(job, "failed"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit.set(jobService.get(job), jobPrev.get(job)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action restartPasses(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "injected",
    jobStatus' = jobStatus.set(job, "restarted"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    keepRepo,
  }

  // Restart and health failures trigger automatic rollback to the pre-deploy
  // commit before any generation is recorded.
  action restartFails(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "injected",
    jobStatus' = jobStatus.set(job, "rolling_back"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit.set(jobService.get(job), jobPrev.get(job)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action healthPasses(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "restarted",
    jobStatus' = jobStatus.set(job, "healthy"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed.set(job, true),
    keepRequests,
    mainCommit' = mainCommit,
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy.set(jobCommit.get(job), true),
    selfUpdateState' = selfUpdateState,
  }

  action healthFails(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "restarted",
    jobStatus' = jobStatus.set(job, "rolling_back"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit.set(jobService.get(job), jobPrev.get(job)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  // Only a job that passed health may become the persisted generation.
  action recordGenerationSuccess(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "healthy",
    jobHealthPassed.get(job),
    commitHealthy.get(jobCommit.get(job)),
    jobStatus' = jobStatus.set(job, "succeeded"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit,
    genCurrent' = genCurrent.set(jobService.get(job), jobCommit.get(job)),
    genPrevious' = genPrevious.set(jobService.get(job), genCurrent.get(jobService.get(job))),
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action autoRollbackPasses(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "rolling_back",
    jobStatus' = jobStatus.set(job, "rolled_back"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed.set(job, true),
    keepRequests,
    keepRepo,
  }

  action autoRollbackFails(job: Job): bool = all {
    jobOp.get(job) == "deploy",
    jobStatus.get(job) == "rolling_back",
    jobStatus' = jobStatus.set(job, "failed"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    keepRepo,
  }

  action startRollbackJob(actor: str, job: Job, service: str): bool = all {
    isAdmin(actor),
    service.in(SERVICES),
    genPrevious.get(service) != "none",
    jobStatus.get(job) == "none",
    not(serviceHasActiveJob(service)),
    not(repoHasActiveJob(repoOf(service))),
    selfUpdateState != "updating",
    mainCommit.get(service) == genCurrent.get(service),
    jobStatus' = jobStatus.set(job, "rolling_back"),
    jobOp' = jobOp.set(job, "rollback"),
    jobService' = jobService.set(job, service),
    jobPrev' = jobPrev.set(job, mainCommit.get(service)),
    jobCommit' = jobCommit.set(job, genPrevious.get(service)),
    jobHealthPassed' = jobHealthPassed.set(job, false),
    keepRequests,
    mainCommit' = mainCommit.set(service, genPrevious.get(service)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action rollbackPasses(job: Job): bool = all {
    jobOp.get(job) == "rollback",
    jobStatus.get(job) == "rolling_back",
    jobHealthPassed.get(job) == false,
    jobStatus' = jobStatus.set(job, "succeeded"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed.set(job, true),
    keepRequests,
    mainCommit' = mainCommit,
    genCurrent' = genCurrent.set(jobService.get(job), jobCommit.get(job)),
    genPrevious' = genPrevious.set(jobService.get(job), "none"),
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  action rollbackFails(job: Job): bool = all {
    jobOp.get(job) == "rollback",
    jobStatus.get(job) == "rolling_back",
    jobStatus' = jobStatus.set(job, "failed"),
    jobOp' = jobOp,
    jobService' = jobService,
    jobPrev' = jobPrev,
    jobCommit' = jobCommit,
    jobHealthPassed' = jobHealthPassed,
    keepRequests,
    mainCommit' = mainCommit.set(jobService.get(job), jobPrev.get(job)),
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = selfUpdateState,
  }

  // Self-update only starts when the engine has no active jobs and holds the
  // engine lock so new jobs cannot start while it is running.
  action startSelfUpdate: bool = all {
    selfUpdateState == "idle",
    noActiveJobs,
    keepRequests,
    keepJobs,
    mainCommit' = mainCommit,
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = "updating",
  }

  action finishSelfUpdate: bool = all {
    selfUpdateState == "updating",
    keepRequests,
    keepJobs,
    mainCommit' = mainCommit,
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = "succeeded",
  }

  action failSelfUpdate: bool = all {
    selfUpdateState == "updating",
    keepRequests,
    keepJobs,
    mainCommit' = mainCommit,
    genCurrent' = genCurrent,
    genPrevious' = genPrevious,
    commitHealthy' = commitHealthy,
    selfUpdateState' = "failed",
  }

  action step: bool = {
    nondet actor = ACTORS.oneOf()
    nondet req = REQUESTS.oneOf()
    nondet service = SERVICES.oneOf()
    nondet job = JOBS.oneOf()
    any {
      createRequest(actor, req, service),
      claimRequest(actor, req),
      releaseClaim(req),
      rejectRequest(actor, req),
      startDeployJob(req, job),
      mergeConflict(job),
      mergeSucceeds(job),
      testPasses(job),
      testFails(job),
      buildPasses(job),
      buildFails(job),
      injectPasses(job),
      injectFails(job),
      restartPasses(job),
      restartFails(job),
      healthPasses(job),
      healthFails(job),
      recordGenerationSuccess(job),
      autoRollbackPasses(job),
      autoRollbackFails(job),
      startRollbackJob(actor, job, service),
      rollbackPasses(job),
      rollbackFails(job),
      startSelfUpdate,
      finishSelfUpdate,
      failSelfUpdate,
    }
  }

  invariant TypeOK: bool = all {
    reqStatus.keys() == REQUESTS,
    reqService.keys() == REQUESTS,
    reqBranch.keys() == REQUESTS,
    reqJob.keys() == REQUESTS,
    jobStatus.keys() == JOBS,
    jobOp.keys() == JOBS,
    jobService.keys() == JOBS,
    jobPrev.keys() == JOBS,
    jobCommit.keys() == JOBS,
    jobHealthPassed.keys() == JOBS,
    mainCommit.keys() == SERVICES,
    genCurrent.keys() == SERVICES,
    genPrevious.keys() == SERVICES,
    commitHealthy.keys() == COMMITS,
    REQUESTS.forall(r => reqStatus.get(r).in(REQUEST_STATES)),
    REQUESTS.forall(r => reqService.get(r) == "none" or reqService.get(r).in(SERVICES)),
    REQUESTS.forall(r => reqJob.get(r) == "none" or reqJob.get(r).in(JOBS)),
    JOBS.forall(j => jobStatus.get(j).in(JOB_STATES)),
    JOBS.forall(j => jobOp.get(j).in(JOB_OPS)),
    JOBS.forall(j => jobOp.get(j) == "none" or jobService.get(j).in(SERVICES)),
    JOBS.forall(j => jobOp.get(j) == "none" or jobPrev.get(j).in(COMMITS)),
    JOBS.forall(j => jobCommit.get(j) == "none" or jobCommit.get(j).in(COMMITS)),
    SERVICES.forall(s => mainCommit.get(s).in(COMMITS)),
    SERVICES.forall(s => genCurrent.get(s).in(COMMITS)),
    SERVICES.forall(s => genPrevious.get(s) == "none" or genPrevious.get(s).in(COMMITS)),
    selfUpdateState.in(SELF_UPDATE_STATES),
  }

  invariant NoMergeWithoutApproval: bool =
    JOBS.forall(j =>
      jobOp.get(j) != "deploy" or jobStatus.get(j) == "none" or
      REQUESTS.exists(r =>
        reqJob.get(r) == j and reqStatus.get(r) == "approved" and reqService.get(r) == jobService.get(j)
      )
    )

  invariant AtMostOneActiveJobPerServiceOrRepo: bool =
    JOBS.forall(a => JOBS.forall(b =>
      a == b or not(jobActive(a) and jobActive(b)) or
      (jobService.get(a) != jobService.get(b) and
       repoOf(jobService.get(a)) != repoOf(jobService.get(b)))
    ))

  invariant GenerationOnlyFromHealthyCommit: bool =
    SERVICES.forall(s =>
      (genCurrent.get(s) == "c0" or commitHealthy.get(genCurrent.get(s))) and
      (genPrevious.get(s) == "none" or commitHealthy.get(genPrevious.get(s)))
    )

  invariant SuccessfulJobPassedHealth: bool =
    JOBS.forall(j =>
      jobStatus.get(j) != "succeeded" or
      (jobHealthPassed.get(j) and commitHealthy.get(jobCommit.get(j)))
    )

  invariant IdleMainMatchesGeneration: bool =
    SERVICES.forall(s =>
      serviceHasActiveJob(s) or mainCommit.get(s) == genCurrent.get(s)
    )

  invariant SelfUpdateOnlyWhenIdle: bool =
    selfUpdateState != "updating" or noActiveJobs

  observation PendingRequest = REQUESTS.exists(r => reqStatus.get(r) == "pending")
  observation SuccessfulDeployment = JOBS.exists(j => jobStatus.get(j) == "succeeded")
  observation SelfUpdateRunning = selfUpdateState == "updating"

  run requestApproveDeploySuccessTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(claimRequest("admin", "q1"))
      .then(startDeployJob("q1", "j1"))
      .then(mergeSucceeds("j1"))
      .then(testPasses("j1"))
      .then(buildPasses("j1"))
      .then(injectPasses("j1"))
      .then(restartPasses("j1"))
      .then(healthPasses("j1"))
      .then(recordGenerationSuccess("j1"))
      .then(all {
        assert(reqStatus.get("q1") == "approved"),
        assert(reqJob.get("q1") == "j1"),
        assert(jobStatus.get("j1") == "succeeded"),
        assert(mainCommit.get("api") == "c1"),
        assert(genCurrent.get("api") == "c1"),
        stay,
      })
  }

  run approvalFailureReleasesRequestTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(claimRequest("admin", "q1"))
      .then(releaseClaim("q1"))
      .then(all {
        assert(reqStatus.get("q1") == "pending"),
        assert(reqJob.get("q1") == "none"),
        stay,
      })
  }

  run rejectRequestTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(rejectRequest("admin", "q1"))
      .then(claimRequest("admin", "q1").fail())
  }

  run mergeConflictLeavesMainTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(claimRequest("admin", "q1"))
      .then(startDeployJob("q1", "j1"))
      .then(mergeConflict("j1"))
      .then(all {
        assert(jobStatus.get("j1") == "failed"),
        assert(mainCommit.get("api") == "c0"),
        assert(genCurrent.get("api") == "c0"),
        assert(not(jobHealthPassed.get("j1"))),
        stay,
      })
  }

  run testFailureRestoresMainTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(claimRequest("admin", "q1"))
      .then(startDeployJob("q1", "j1"))
      .then(mergeSucceeds("j1"))
      .then(testFails("j1"))
      .then(all {
        assert(jobStatus.get("j1") == "failed"),
        assert(mainCommit.get("api") == jobPrev.get("j1")),
        assert(genCurrent.get("api") == "c0"),
        stay,
      })
  }

  run healthFailureAutoRollbackTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(claimRequest("admin", "q1"))
      .then(startDeployJob("q1", "j1"))
      .then(mergeSucceeds("j1"))
      .then(testPasses("j1"))
      .then(buildPasses("j1"))
      .then(injectPasses("j1"))
      .then(restartPasses("j1"))
      .then(healthFails("j1"))
      .then(autoRollbackPasses("j1"))
      .then(all {
        assert(jobStatus.get("j1") == "rolled_back"),
        assert(mainCommit.get("api") == "c0"),
        assert(genCurrent.get("api") == "c0"),
        stay,
      })
  }

  run busyServiceRejectsSecondJobTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(createRequest("alice", "q2", "api"))
      .then(claimRequest("admin", "q1"))
      .then(startDeployJob("q1", "j1"))
      .then(mergeSucceeds("j1"))
      .then(claimRequest("admin", "q2"))
      .then(startDeployJob("q2", "j2").fail())
  }

  run rollbackToPreviousGenerationTest: bool = {
    init
      .then(createRequest("alice", "q1", "api"))
      .then(claimRequest("admin", "q1"))
      .then(startDeployJob("q1", "j1"))
      .then(mergeSucceeds("j1"))
      .then(testPasses("j1"))
      .then(buildPasses("j1"))
      .then(injectPasses("j1"))
      .then(restartPasses("j1"))
      .then(healthPasses("j1"))
      .then(recordGenerationSuccess("j1"))
      .then(startRollbackJob("admin", "j2", "api"))
      .then(rollbackPasses("j2"))
      .then(all {
        assert(genCurrent.get("api") == "c0"),
        assert(genPrevious.get("api") == "none"),
        assert(jobStatus.get("j2") == "succeeded"),
        assert(mainCommit.get("api") == "c0"),
        stay,
      })
  }

  run selfUpdateBlocksJobsTest: bool = {
    init
      .then(startSelfUpdate)
      .then(createRequest("alice", "q1", "api"))
      .then(claimRequest("admin", "q1"))
      .then(startDeployJob("q1", "j1").fail())
  }
}
