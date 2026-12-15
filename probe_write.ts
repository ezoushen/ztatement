    const capture = vi.fn();
    const notify = vi.fn();
    const order: string[] = [];
    prisma.$transaction.mockImplementation(async (work) => {
      const result = await work(tx);
      order.push("staged");
      if (mode === "rollback") throw new Error("synthetic rollback");
      order.push("commit");
      return result;
    });
    capture.mockImplementation(() => order.push("analytics"));
    notify.mockImplementation(async () => {
      order.push("notify");
      if (mode === "lost") throw new Error("synthetic notification failure");
    });
    const send = () => /* SEND */
    if (mode === "rollback") {
      await expect(send()).rejects.toThrow("synthetic rollback");
      expect(tx.event.create).toHaveBeenCalledOnce();
      expect(order).toEqual(["staged"]);
      expect(capture).not.toHaveBeenCalled();
      expect(notify).not.toHaveBeenCalled();
      return;
    }
    if (mode === "lost") await expect(send()).rejects.toThrow("synthetic notification failure");
    else await send();
    expect(order).toEqual(["staged","commit","analytics","notify"]);
    expect(tx.message.create.mock.calls[0][0].data.clientNonce).toBe(nonce);
    const event = tx.event.create.mock.calls[0][0].data;
    expect(event.payload).toMatchObject({messageId:"msg-1",author:{id:"user-1"},role:"user",blocks:[{kind:"text",text:"both of you?"}],replyToMessageId:undefined});
    expect(capture.mock.calls).toEqual([["user-1",{name:"message_sent",trigger:"user"},{id:"msg-1",at:expect.any(Date)}]]);
    expect(notify.mock.calls).toEqual([["thread-1",1]]);
    if (mode === "retry") {
      prisma.message.findUnique.mockResolvedValue({id:"msg-1",seq:1,sourceRuns:[{id:"run-1",taskId:"task-1",status:"running"}]});
      prisma.event = {findFirst:vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce({seq:1})};
      await send();
      expect(tx.event.create).toHaveBeenCalledOnce();
      expect(capture).toHaveBeenCalledOnce();
      expect(notify.mock.calls).toEqual([["thread-1",1],["thread-1",1]]);
    }
    return event;
}
