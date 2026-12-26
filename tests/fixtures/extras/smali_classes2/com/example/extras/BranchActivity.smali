.class public Lcom/example/extras/BranchActivity;
.super Landroid/app/Activity;


# virtual methods
.method protected onCreate(Landroid/os/Bundle;)V
    .locals 5
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "()V"
        }
    .end annotation

    invoke-virtual {p0}, Lcom/example/extras/BranchActivity;->getIntent()Landroid/content/Intent;

    move-result-object v0

    const/4 v3, 0x0

    # the keys are set before the switches that lead to where they're read
    const-string v1, "mode"

    const-string v2, "level"

    invoke-virtual {v0}, Landroid/content/Intent;->getFlags()I

    move-result v4

    packed-switch v4, :pswitch_data_0

    sparse-switch v4, :sswitch_data_0

    goto/16 :goto_0

    :pswitch_0
    const-string v1, "not a key: another branch"

    throw v1

    :pswitch_1
    invoke-virtual {v0, v1, v3}, Landroid/content/Intent;->getIntExtra(Ljava/lang/String;I)I

    goto :goto_0

    :sswitch_0
    invoke-virtual {v0, v2, v3}, Landroid/content/Intent;->getIntExtra(Ljava/lang/String;I)I

    # one of two keys
    :goto_0
    if-eqz v4, :cond_0

    const-string v1, "new_id"

    goto :goto_1

    :cond_0
    const-string v1, "old_id"

    :goto_1
    invoke-virtual {v0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;

    const-string v1, "fallback"

    :try_start_0
    invoke-static {v4}, Ljava/lang/Integer;->toString(I)Ljava/lang/String;

    move-result-object v1
    :try_end_0
    .catch Ljava/lang/IllegalStateException; {:try_start_0 .. :try_end_0} :catch_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-void

    :catch_0
    move-exception v2

    invoke-virtual {v0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;

    :catchall_0
    const-string/jumbo v1, "key \ud83d\udd11"

    invoke-virtual {v0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;

    return-void

    :pswitch_data_0
    .packed-switch 0x1
        :pswitch_0
        :pswitch_1
    .end packed-switch

    :sswitch_data_0
    .sparse-switch
        -0x5 -> :pswitch_0
        0x64 -> :sswitch_0
    .end sparse-switch
.end method
