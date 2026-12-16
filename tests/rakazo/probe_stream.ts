  const identity={userId:"collector-1",spaceId:"workspace-1",isAdmin:false,isDeploymentOwner:false};
  it("preflight checks only dedicated identity and the pinned group head",async()=>{
    const {checkAccount}=await import("../../../../adapters/rakazo/account_feed.mjs");
    const head=vi.fn(async()=>({threadId:"thread-1",cursor:42}));
    const subscribe=vi.fn();
    const binding={group:"group-1",thread:"thread-1",space:"workspace-1",subject:"user-1",collector:"collector-1"};
    const client={me:async()=>identity,threads:{head,subscribe}};
    expect(await checkAccount(client,binding)).toBe(42);
    await expect(checkAccount(client,{...binding,subject:"collector-1"})).rejects.toThrow();
    expect(head).toHaveBeenCalledExactlyOnceWith({groupId:"group-1"});
    expect(subscribe).not.toHaveBeenCalled();
  });
  it("rejects a personal, wrong Space or elevated login before group lookup",async()=>{
    const {followAccount}=await import("../../../../adapters/rakazo/account_feed.mjs");
    const head=vi.fn();
    for(const patch of [{userId:"user-1"},{userId:"other"},{spaceId:"other"},{isAdmin:true},{isDeploymentOwner:true}]){
      await expect(followAccount({me:async()=>({...identity,...patch}),threads:{head}},
        process.env.FIXTURE_PYTHON,process.cwd()+"/fixture.json")).rejects.toThrow("Collector identity mismatch");
    }
    expect(head).not.toHaveBeenCalled();
  });
  it("group stream delivers own and other accounts, bot, edit and reply", async () => {
    const {client, emit, deps, stillAuthorized}=threadStream();
    const stream=await client.threads.subscribe({groupId:"group-1",cursor:7});
    for (const [index,id] of ["user-1","user-2","bot-1","user-1"].entries()) {
      const payload={messageId:"msg-"+index,seq:index,role:index===2?"assistant":"user",
        author:{id},blocks:[{kind:"text",text:"fixture"}],replyToMessageId:index===3?"msg-0":null};
      const type=index===1?"thread.message.updated":"thread.message.created";
      emit(8+index,"",{payload,type});
      const item=await stream.next();
      expect(item.value).toMatchObject({seq:8+index,type,payload});
    }
    expect(deps.events.follow).toHaveBeenCalledWith("thread-1",7,expect.anything());
    stillAuthorized.mockResolvedValue(false);
    vi.setSystemTime(Date.now()+SESSION_RECHECK_MS);
    emit(12,"expired");
    await expect(stream.next()).rejects.toMatchObject({code:"UNAUTHORIZED"});
  });
  it("routes a synthetic API-marked group send into a persistent collector",async()=>{
    const {followAccount}=await import("../../../../adapters/rakazo/account_feed.mjs");
    const {client, emit}=threadStream();
    const event=await sent("api:05ed60b2-64a6-42e7-82b2-07d7fc693faf");
    const observed:number[]=[];
    const bounded={me:async()=>identity,threads:{head:async()=>({threadId:"thread-1",cursor:observed.length?12:7}),subscribe:async function* (input){
      observed.push(input.cursor);
      if (input.cursor!==7) return;
      const stream=await client.threads.subscribe(input);
      emit(8,"",{payload:event.payload});
      const frame=(await stream.next()).value;
      yield frame;
      yield frame;
      await stream.return();
    }}};
    for(let i=0;i<2;i++) await followAccount(bounded,process.env.FIXTURE_PYTHON,process.cwd()+"/fixture.json");
    expect(observed).toEqual([7,8]);
    bounded.threads.head=async()=>({threadId:"thread-1",cursor:6});
    await expect(followAccount(bounded,process.env.FIXTURE_PYTHON,process.cwd()+"/fixture.json"))
      .rejects.toThrow("Group cursor moved backwards");
    expect(observed).toEqual([7,8]);
  });
  it("same account sees its own API event, resumes at last seen cursor and stops on expiry", async () => {
    // The actor is the synthetic sender. No browser, token or session provider.
    const actor = {
      userId: "user-1",
      spaceId: "workspace-1",
      email: "user@example.invalid",
      isDeploymentOwner: true,
    };
    const groupId = "group-1";
    const event = await sent("api:05ed60b2-64a6-42e7-82b2-07d7fc693faf");
    const first = threadStream();
    const open = (
      { deps, stillAuthorized }: ReturnType<typeof threadStream>,
      active = true,
    ) =>
      createRouterClient(createRouter(deps), {
        context: { actor: active ? actor : null, stillAuthorized },
      });
    const client = open(first);
    const stream = await client.threads.subscribe({ groupId, cursor: 7 });
    first.emit(8, "", { payload: event.payload });
    const own = (await stream.next()).value;
    expect(own).toMatchObject({
      seq: 8,
      threadId: "thread-1",
      payload: {
        author: { id: actor.userId },
        role: "user",
        messageId: "msg-1",
        blocks: [{ kind: "text", text: "both of you?" }],
      },
    });
    await stream.return();
    const second = threadStream();
    const resumed = await open(second).threads.subscribe({
      groupId,
      cursor: own.seq,
    });
    second.emit(9, "", {
      payload: {
        ...event.payload,
        messageId: "msg-2",
        replyToMessageId: "msg-1",
      },
    });
    expect((await resumed.next()).value).toMatchObject({
      seq: 9,
      payload: { author: { id: actor.userId }, replyToMessageId: "msg-1" },
    });
    expect(second.deps.events.follow).toHaveBeenCalledWith(
      "thread-1",
      8,
      expect.anything(),
    );
    second.stillAuthorized.mockResolvedValue(false);
    vi.setSystemTime(Date.now() + SESSION_RECHECK_MS);
    second.emit(10, "after expiry");
    await expect(resumed.next()).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(second.follow.return).toHaveBeenCalled();
    const expired = threadStream();
    await expect(
      open(expired, false).threads.head({ groupId }),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(expired.deps.events.follow).not.toHaveBeenCalled();
  });
  it("same non-owner actor reaches both active groups in its Space", async()=>{
    const {client,emit,deps}=threadStream();
    for(const i of [1,2]){
      const stream=await client.threads.subscribe({groupId:"group-"+i,cursor:7});
      emit(8,"fixture",{threadId:"thread-"+i});
      expect((await stream.next()).value.threadId).toBe("thread-"+i);
      expect(deps.events.follow).toHaveBeenLastCalledWith("thread-"+i,7,expect.anything());
      await stream.return();
    }
  });
  it("other Space group never reaches the event source",async()=>{
    const {client,deps}=threadStream();
    await expect((async()=>{
      const stream=await client.threads.subscribe({groupId:"group-3",cursor:7});
      await stream.next();
    })()).rejects.toThrow();
    expect(deps.events.follow).not.toHaveBeenCalled();
  });
  it("mismatched group head stops before any subscription",async()=>{
    const {followAccount}=await import("../../../../adapters/rakazo/account_feed.mjs");
    const subscribe=vi.fn();
    await expect(followAccount({me:async()=>identity,threads:{head:async()=>({threadId:"thread-2",cursor:7}),subscribe}},
      process.env.FIXTURE_PYTHON,process.cwd()+"/fixture.json")).rejects.toThrow("Group binding changed");
    expect(subscribe).not.toHaveBeenCalled();
  });
  it("denies a missing actor",async()=>{
    const {deps}=threadStream();
    const client=createRouterClient(createRouter(deps),{context:{actor:null}});
    await expect((async()=>{
      const stream=await client.threads.subscribe({groupId:"group-1",cursor:0});
      await stream.next();
    })()).rejects.toMatchObject({code:"UNAUTHORIZED"});
    expect(deps.events.follow).not.toHaveBeenCalled();
  });
});
  it("group send stores different nonces but emits indistinguishable payloads",async()=>{
    const uuid="05ed60b2-64a6-42e7-82b2-07d7fc693faf";
    const a=await sent(uuid);
    const b=await sent("api:"+uuid);
    expect(a.payload).toMatchObject({author:{id:"user-1"},messageId:"msg-1",role:"user",blocks:[{kind:"text",text:"both of you?"}]});
    expect(a.payload).toEqual(b.payload);
    expect(a.payload).not.toHaveProperty("clientNonce");
    expect(a.payload).not.toHaveProperty("keyId");
  });

it("non-default Space invite removes the new guest's default membership",async()=>{
  const {acceptSpaceInvite}=await import("../../../../packages/db/src/spaces/space-invites.ts");
  const entries=new Map<string,string>();
  const tx={
    $queryRaw:vi.fn(async()=>[{allowGuests:true,allowedDomains:[]}]),
    spaceInvite:{
      findUnique:async()=>({id:"fixture",spaceId:"isolated",acceptedAt:null,
        expiresAt:new Date(Date.now()+60000),
        space:{organizationId:"org",isDefault:false,organization:{allowGuests:true,allowedDomains:[]}}}),
      updateMany:async()=>({count:1}),
    },
    space:{findUnique:async()=>({deletingAt:null,pausedAt:null})},
    member:{
      findUnique:async()=>null,
      create:async({data})=>{
        // Simulate the default membership inserted by the organization trigger.
        entries.set("default-space-member:"+data.id,"default");
      },
    },
    spaceMember:{
      count:async({where})=>{
        expect(where).toEqual({organizationId:"org",userId:"collector"});
        return entries.size;
      },
      findUnique:async()=>null,
      deleteMany:async({where})=>{
        expect(where.userId).toBe("collector");
        expect(entries.delete(where.id)).toBe(true);
      },
      upsert:async({create})=>{
        expect(create.role).toBe("member");
        expect(create.userId).toBe("collector");
        entries.set(create.id,create.spaceId);
      },
    },
  };
  const result=await acceptSpaceInvite({$transaction:fn=>fn(tx)} as never,
    {token:"fixture",userId:"collector",requireVerifiedEmail:true});
  expect(result.joined).toBe(true);
  expect([...entries.values()]).toEqual(["isolated"]);
});
  it.each(["retry", "rollback", "lost"])("write boundary %s", async (mode) => {
    await sent("nonce-fixture", mode);
  });
