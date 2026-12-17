.class public Lcom/example/extras/SyncService;
.super Landroid/app/Service;


# virtual methods
.method public onStartCommand(Landroid/content/Intent;II)I
    .locals 4

    move-object v2, p1

    const-string v3, "token"

    invoke-virtual/range {v2 .. v3}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;

    const/4 v0, 0x2

    return v0
.end method
