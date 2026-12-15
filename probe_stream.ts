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
    const {followAccount}=await import("../../../../account_feed.mjs");
    const {client, emit}=threadStream();
    const event=await sent("api:05ed60b2-64a6-42e7-82b2-07d7fc693faf");
    const observed:number[]=[];
    const bounded={threads:{head:async()=>({threadId:"thread-1"}),subscribe:async function* (input){
      observed.push(input.cursor);
      if (input.cursor!==7) return;
      const stream=await client.threads.subscribe(input);
      emit(8,"",{payload:event.payload});
      yield (await stream.next()).value;
      await stream.return();
    }}};
    for(let i=0;i<2;i++) await followAccount(bounded,process.env.FIXTURE_PYTHON,process.cwd()+"/fixture.json");
    expect(observed).toEqual([7,8]);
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
    const {followAccount}=await import("../../../../account_feed.mjs");
    const subscribe=vi.fn();
    await expect(followAccount({threads:{head:async()=>({threadId:"thread-2"}),subscribe}},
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
    $queryRaw:vi.fn(async()=>[{allowedDomains:[]}]),
    spaceInvite:{
      findUnique:async()=>({id:"fixture",spaceId:"isolated",acceptedAt:null,
        expiresAt:new Date(Date.now()+60000),
        space:{organizationId:"org",isDefault:false,organization:{allowedDomains:[]}}}),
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
