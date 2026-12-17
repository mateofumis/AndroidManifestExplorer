.class final Lcom/example/extras/TransferActivity$onCreate$1;
.super Ljava/lang/Object;


# virtual methods
.method public final run(Landroid/content/Intent;)V
    .locals 2

    const-string v0, "receipt"

    const-class v1, Landroid/os/Bundle;

    invoke-static {p1, v0, v1}, Landroidx/core/content/IntentCompat;->getParcelableExtra(Landroid/content/Intent;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;

    return-void
.end method
