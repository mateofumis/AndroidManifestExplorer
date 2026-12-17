.class public Lcom/example/extras/StateActivity;
.super Landroid/app/Activity;


# virtual methods
.method protected onCreate(Landroid/os/Bundle;)V
    .locals 1

    # saved instance state, not an extra: no getExtras() in this method
    const-string v0, "draft"

    invoke-virtual {p1, v0}, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;

    return-void
.end method
