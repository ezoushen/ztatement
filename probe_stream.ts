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
