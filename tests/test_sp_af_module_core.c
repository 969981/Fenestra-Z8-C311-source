/* Run the sp_af frontend through the real service path on the host: src/services.c
 * fx_service_dispatch (sequence, generation and capability gates) into
 * src/platform.c fx_platform_dispatch (declare_binding, FX_BIND_OPEN,
 * FX_BIND_COPY, FX_BIND_CALL with the AAPCS64 frame, put, poll, input).
 * Only the platform IO is synthetic: the two mask words at 0xA03D49D08 and the
 * slot's write handler (nativepacks/sp_af/write_handler.S: filter, direct
 * write, filtered pair back). No device. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef SP_AF_MODULE
#define SP_AF_MODULE "../modules/sp_af/module.c"
#endif
#include SP_AF_MODULE

#define SEED_PHOTO 0x5F0u
#define SEED_VIDEO 0x6F0u
#define REQUIRED_CAPS 0x3F0000u /* QUERY|MEMORY|FILES|NATIVE|MENU|BINDING: what the module requires and the owner gets */
#define MASK_BASE UINT64_C(0xA03D49D08) /* the photo word; the video word follows at +4 */
#define STATUS_LABEL "状态"
#define OFF_TEXT "关闭"
#define ON_TEXT "开启"

/* the two mask words as the camera holds them, and what the handler received */
static uint32_t memory[2],want_photo,want_video;
static uint32_t copies,frames,refuse_write;
static uint64_t frame_photo,frame_video;
static uint64_t last_frame[9];
/* the camera side in call order: every copy with the words it returned, every frame with the words it carried */
enum {OP_COPY=1u,OP_FRAME=2u};
static struct {uint32_t kind,a,b;} log[512];
static uint32_t log_n;
static void logged(uint32_t kind,uint32_t a,uint32_t b) {assert(log_n<512u);log[log_n].kind=kind;log[log_n].a=a;log[log_n].b=b;++log_n;}

static FxResult io_read(void *context,uint64_t address,void *out,uint32_t bytes) {
    /* src/platform_native.c read_bytes reads the address directly; only the two mask words exist here */
    (void)context;
    if(address<MASK_BASE || address-MASK_BASE>8u || bytes>8u || address-MASK_BASE>8u-bytes)return FX_BOUNDS;
    memcpy(out,(const uint8_t *)memory+(size_t)(address-MASK_BASE),bytes);++copies;logged(OP_COPY,memory[0],memory[1]);return FX_OK;
}
static uint64_t placeholder(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h) {
    (void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;return a; /* never called: the profile's one binding */
}
static FxResult io_call_frame(void *context,const FxNamedBinding *binding,FxNativeCallFrame *frame) {
    (void)context;
    assert(!strcmp(binding->name,"sp_af.write") && binding->kind==FX_BIND_FUNCTION && binding->abi==FX_CALL_AAPCS64 &&
           binding->address==SP_AF_HANDLER_ADDRESS); /* the module bound the slot's handler, nothing else */
    ++frames;frame_photo=frame->integer[0];frame_video=frame->integer[1];logged(OP_FRAME,(uint32_t)frame->integer[0],(uint32_t)frame->integer[1]);
    for(uint32_t i=0u;i<9u;++i)last_frame[i]=frame->integer[i];
    if(refuse_write)return FX_STATE;
    /* write_handler.S: 32-bit AND with the bit sets clears the upper half, then both words are written straight back */
    memory[0]=(uint32_t)frame->integer[0]&SP_AF_PHOTO_BITS;memory[1]=(uint32_t)frame->integer[1]&SP_AF_VIDEO_BITS;
    frame->result[0]=memory[0];frame->result[1]=memory[1];return FX_OK;
}
static const FxNamedBinding profile_bindings[1]={{"test.profile.placeholder",FX_BIND_FUNCTION,FX_CALL_U64_8,1u,0u,0u,0u,
    (uint64_t)(uintptr_t)&placeholder,{0u}}};
static const FxPlatform platform={FX_PLATFORM_ABI,1u,"Z8","C3.11",{0u},profile_bindings,
    {0u,io_read,0u,0u,0u,0u,0u,io_call_frame},{0u}};
static FxPlatformOwner owner;
static FxServiceOwner service;
static FxServiceExchange wire;
static FxServiceModule api;
static FxResult backend_call(void *context,const FxServiceRequest *q,FxServiceReply *a) {
    return fx_platform_dispatch((FxPlatformOwner *)context,q,a); /* fx_z8_service_call without the native refresh */
}
static FxResult backend_stop(void *context,uint32_t panic) {return fx_platform_stop((FxPlatformOwner *)context,panic);}

static void reset(uint32_t seed_photo,uint32_t seed_video,uint32_t caps) {
    client=(FxSdkClient){0};stage=unavailable=row_index=photo=video=0u;mask_binding=write_binding=0u; /* status_pending and the next_ words are written before they are read */
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)revision[i]=shown[i]=0u;
    memset(&owner,0,sizeof(owner));memset(&service,0,sizeof(service));memset(&wire,0,sizeof(wire));
    /* menu.c: the owner and the service of one module receive caps = required | optional */
    assert(fx_platform_init(&owner,&platform,9u,5u,caps)==FX_OK);
    fx_service_init(&service,9u,5u,caps,(FxServiceBackend){&owner,backend_call,backend_stop});
    api=(FxServiceModule){.base={.bytes=sizeof(api)},.service_abi=FX_SERVICE_ABI,.owner=9u,.generation=5u,
        .capabilities=caps,.exchange=&wire};
    memory[0]=seed_photo;memory[1]=seed_video;want_photo=seed_photo;want_video=seed_video;
    copies=frames=refuse_write=log_n=0u;frame_photo=frame_video=0u;memset(last_frame,0,sizeof(last_frame));
}
static void step(void) {
    assert(fenestra_module_entry(&api.base)==0);
    if(!client.pending)return;
    assert(wire.request.sequence==client.sequence && wire.request.generation==5u);
    FxResult r=fx_service_dispatch(&service,&wire.request,&wire.reply);
    assert(r==(FxResult)wire.reply.result && wire.reply.sequence==client.sequence);
}
static void ticks(uint32_t n){for(uint32_t i=0u;i<n;++i)step();}
static void boot(void){ticks(60u);assert(stage==POLL);}
static uint32_t index_of(uint32_t bit){for(uint32_t i=0u;i<SP_AF_ROWS;++i)if(sp_af_rows[i].bit==bit)return i;assert(0);return 0u;}
/* the core's slot of a control id; the 13 controls of this module stay in the inline store */
static uint32_t slot_of(uint32_t id) {
    assert(!owner.ui_controls);
    for(uint32_t i=0u;i<owner.control_count;++i)if(owner.controls[i].id==id)return i;
    assert(0);return 0u;
}
static const FxUiControl *core_control(uint32_t id) {return &owner.controls[slot_of(id)];}
static uint32_t core_revision(uint32_t id) {return owner.control_revisions[slot_of(id)];}
/* src/native_ui.c fx_native_ui_option: the picker's copy of the row and the revision the user saw */
static FxResult pick_with(uint32_t id,uint32_t value,uint32_t seen_revision) {
    FxUiControl observed=*core_control(id);
    return fx_ui_route_observed(&owner,&observed,seen_revision,FX_INPUT_CHANGE,value);
}
static void pick(uint32_t id,uint32_t value) {assert(pick_with(id,value,core_revision(id))==FX_OK);}
static uint32_t on_bits(void) {
    uint32_t mask=0u;
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)if(core_control(SP_AF_ROW+i)->value)mask|=sp_af_rows[i].bit;
    return mask;
}
static const char *shown_status(void) {return core_control(SP_AF_STATUS)->text;}
static void check_status(void) {
    char expect[FX_UI_TEXT];
    snprintf(expect,sizeof(expect),"照片 %04X / 视频 %04X",memory[0],memory[1]);
    assert(!strcmp(shown_status(),expect));
}
static void check_rows(uint32_t enabled) {
    assert(owner.control_count==SP_AF_STATUS);
    for(uint32_t i=0u;i<SP_AF_ROWS;++i) {
        const FxUiControl *c=core_control(SP_AF_ROW+i);
        assert(c->id==SP_AF_ROW+i && c->parent==SP_AF_PAGE && c->kind==FX_UI_CHOICE && c->option_count==2u && c->value<2u && !c->text[0]);
        assert((c->flags&FX_UI_VISIBLE) && ((c->flags&FX_UI_ENABLED)?1u:0u)==enabled && !(c->flags&~7u));
        assert(!strcmp(c->label,sp_af_rows[i].label) && !strcmp(c->options[0],OFF_TEXT) && !strcmp(c->options[1],ON_TEXT));
        /* the stamp the module expects from a change is the control's real revision in the core */
        assert(revision[i]==core_revision(SP_AF_ROW+i));
    }
    assert(core_control(SP_AF_PAGE)->kind==FX_UI_PAGE && !core_control(SP_AF_PAGE)->parent && (core_control(SP_AF_PAGE)->flags&FX_UI_ENABLED));
    assert(!strcmp(core_control(SP_AF_PAGE)->label,"单点AF拍摄对象侦测"));
    assert(core_control(SP_AF_STATUS)->kind==FX_UI_ACTION && !(core_control(SP_AF_STATUS)->flags&FX_UI_ENABLED));
    assert(!strcmp(core_control(SP_AF_STATUS)->label,STATUS_LABEL));
}
/* one pick of `bit` to `value`: the module reads the words, sends exactly one frame with the camera's words
 * changed in that row's bit only, then reads back; in the core only that row (and the status row) get a new revision */
static void toggle(uint32_t bit,uint32_t value) {
    uint32_t i=index_of(bit),id=SP_AF_ROW+i,frames_before=frames,copies_before=copies,log_before=log_n;
    uint32_t kept[SP_AF_ROWS];for(uint32_t k=0u;k<SP_AF_ROWS;++k)kept[k]=core_revision(SP_AF_ROW+k);
    uint32_t status_kept=core_revision(SP_AF_STATUS),p=sp_af_rows[i].photo_mode?bit:0u,v=sp_af_rows[i].video_mode?bit:0u;
    uint32_t fresh_photo=memory[0],fresh_video=memory[1];
    if(value){want_photo|=p;want_video|=v;}else{want_photo&=~p;want_video&=~v;}
    assert(core_control(id)->value!=value);
    pick(id,value);ticks(40u);
    assert(stage==POLL && frames==frames_before+1u && copies==copies_before+2u);
    assert(log_n==log_before+3u); /* read, write, read back: the read comes before every write */
    assert(log[log_before].kind==OP_COPY && log[log_before].a==fresh_photo && log[log_before].b==fresh_video);
    assert(log[log_before+1u].kind==OP_FRAME && log[log_before+1u].a==want_photo && log[log_before+1u].b==want_video);
    assert(log[log_before+2u].kind==OP_COPY && log[log_before+2u].a==want_photo && log[log_before+2u].b==want_video);
    assert(frame_photo==want_photo && frame_video==want_video); /* both words, or the one domain the row covers */
    for(uint32_t k=2u;k<9u;++k)assert(last_frame[k]==0u); /* only the two mask words travel */
    assert((frame_photo>>32)==0u && (frame_video>>32)==0u);
    assert(memory[0]==want_photo && memory[1]==want_video);
    assert(core_control(id)->value==value && core_revision(id)!=kept[i] && core_revision(SP_AF_STATUS)!=status_kept);
    for(uint32_t k=0u;k<SP_AF_ROWS;++k)if(k!=i)assert(core_revision(SP_AF_ROW+k)==kept[k]); /* no other row is republished */
    assert(on_bits()==((want_photo|want_video)&(SP_AF_PHOTO_BITS|SP_AF_VIDEO_BITS)));
    check_status();
}
/* Ruling T7-2: the settings block restored the whole record from its flash copy between the module's last read
 * and this pick (the real core sees the words change under its binding). The module must read first, then change
 * only its own bit on the words it just read; the stale model must not write its old bits back. */
static void toggle_restored(uint32_t bit,uint32_t value,uint32_t restored_photo,uint32_t restored_video,uint32_t refuse) {
    uint32_t i=index_of(bit),id=SP_AF_ROW+i,frames_before=frames,copies_before=copies,log_before=log_n;
    uint32_t p=sp_af_rows[i].photo_mode?bit:0u,v=sp_af_rows[i].video_mode?bit:0u;
    assert(memory[0]==want_photo && memory[1]==want_video && photo==want_photo && video==want_video);
    memory[0]=restored_photo;memory[1]=restored_video; /* the restore writer puts the flash copy back as it is */
    uint32_t fresh_photo=memory[0],fresh_video=memory[1]; /* what the module's read returns */
    uint32_t clean_photo=fresh_photo&SP_AF_PHOTO_BITS,clean_video=fresh_video&SP_AF_VIDEO_BITS; /* what its filter keeps */
    uint32_t expect_photo=value?(clean_photo|p):(clean_photo&~p),expect_video=value?(clean_video|v):(clean_video&~v);
    uint32_t kept[SP_AF_ROWS];for(uint32_t k=0u;k<SP_AF_ROWS;++k)kept[k]=core_revision(SP_AF_ROW+k);
    assert(core_control(id)->value!=value);
    refuse_write=refuse;pick(id,value);ticks(60u);
    /* read, frame, and (only when the frame was accepted) the read-back */
    assert(stage==POLL && frames==frames_before+1u && copies==copies_before+(refuse?1u:2u) && log_n==log_before+(refuse?2u:3u));
    assert(log[log_before].kind==OP_COPY && log[log_before].a==fresh_photo && log[log_before].b==fresh_video);
    assert(log[log_before+1u].kind==OP_FRAME && log[log_before+1u].a==expect_photo && log[log_before+1u].b==expect_video);
    if(!refuse)assert(log[log_before+2u].kind==OP_COPY);
    assert(frame_photo==expect_photo && frame_video==expect_video); /* only this row's bit changed on the fresh words */
    assert(photo==memory[0] && video==memory[1]); /* the model is the camera's state again, refused or not */
    if(refuse) {
        /* the refused frame wrote nothing; the disabled page shows the restored words, every row republished */
        assert(unavailable && !strcmp(shown_status(),"功能未准备完成") && memory[0]==restored_photo && memory[1]==restored_video);
        want_photo=clean_photo;want_video=clean_video;check_rows(0u); /* the page shows the filtered fresh words */
        for(uint32_t k=0u;k<SP_AF_ROWS;++k)assert(core_revision(SP_AF_ROW+k)!=kept[k]);
    } else {
        assert(memory[0]==expect_photo && memory[1]==expect_video);
        want_photo=expect_photo;want_video=expect_video;
        assert(core_revision(id)!=kept[i]); /* the picked row is republished from the fresh words */
    }
    for(uint32_t k=0u;k<SP_AF_ROWS;++k)assert(core_control(SP_AF_ROW+k)->value==((sp_af_rows[k].bit&(want_photo|want_video))?1u:0u)); /* the page shows the camera */
    assert(on_bits()==((want_photo|want_video)&(SP_AF_PHOTO_BITS|SP_AF_VIDEO_BITS)));
    if(!refuse)check_status(); /* a refused page shows the unavailable text instead */
    refuse_write=0u;
}
/* A hand-built platform request for a second owner, straight into fx_platform_dispatch
 * (the service gates are exercised by the module scenarios above). */
static FxPlatformOwner probe_owner;
static FxServiceReply probe_request(uint32_t op,const void *data,uint32_t bytes,uint64_t a1,uint64_t a2,uint64_t a3) {
    FxServiceRequest q;memset(&q,0,sizeof(q));q.operation=FX_S_PLATFORM;q.arg[0]=op;q.arg[1]=a1;q.arg[2]=a2;q.arg[3]=a3;
    q.bytes=bytes;if(bytes)memcpy(q.data,data,bytes);
    FxServiceReply a;memset(&a,0,sizeof(a));a.result=(uint32_t)fx_platform_dispatch(&probe_owner,&q,&a);return a;
}
int main(void) {
    /* 1. first boot with the component entry's seeds through the real core */
    reset(SEED_PHOTO,SEED_VIDEO,REQUIRED_CAPS);boot();
    assert(owner.binding_count==2u && service.last_sequence==client.sequence && copies==1u && frames==0u && stage==POLL);
    assert(mask_binding!=write_binding && mask_binding && write_binding);
    check_rows(1u);
    assert(on_bits()==0x7F0u && photo==SEED_PHOTO && video==SEED_VIDEO); /* 3/4/6/C/D + 3D + subject-tracking + auto */
    check_status();
    uint32_t before_copies=copies,before_frames=frames,before_revision=owner.revision;
    ticks(30u);assert(copies==before_copies && frames==before_frames && owner.revision==before_revision); /* idle: no traffic */
    /* 2. every dual-domain row sets or clears both words in one frame */
    static const uint32_t dual[]={0x1u,0x10u,0x20u,0x40u,0x80u,0x400u};
    for(uint32_t k=0u;k<6u;++k){assert(sp_af_rows[index_of(dual[k])].photo_mode && sp_af_rows[index_of(dual[k])].video_mode);
        toggle(dual[k],!core_control(SP_AF_ROW+index_of(dual[k]))->value);}
    assert(want_photo==0x101u && want_video==0x201u);
    for(uint32_t k=0u;k<6u;++k)toggle(dual[k],!core_control(SP_AF_ROW+index_of(dual[k]))->value);
    assert(want_photo==SEED_PHOTO && want_video==SEED_VIDEO);
    /* 3. photo-only rows touch the photo word only; the video-only row the video word only */
    static const uint32_t photo_only[]={0x2u,0x4u,0x8u,0x100u};
    uint32_t video_before=want_video,photo_before=want_photo;
    for(uint32_t k=0u;k<4u;++k){assert(sp_af_rows[index_of(photo_only[k])].photo_mode && !sp_af_rows[index_of(photo_only[k])].video_mode);
        toggle(photo_only[k],!core_control(SP_AF_ROW+index_of(photo_only[k]))->value);}
    assert(want_video==video_before && want_photo==(photo_before^0x10Eu));
    for(uint32_t k=0u;k<4u;++k)toggle(photo_only[k],!core_control(SP_AF_ROW+index_of(photo_only[k]))->value);
    assert(want_photo==photo_before && want_video==video_before);
    assert(!sp_af_rows[index_of(0x200u)].photo_mode && sp_af_rows[index_of(0x200u)].video_mode);
    toggle(0x200u,0u);assert(want_photo==photo_before && want_video==(video_before&~0x200u));
    toggle(0x200u,1u);assert(want_photo==photo_before && want_video==video_before);
    /* 4. choosing the shown value again bumps the row's revision in the core; the row must stay responsive */
    {
        uint32_t i=index_of(0x10u),id=SP_AF_ROW+i,current=core_control(id)->value,frames_before=frames,copies_before=copies;
        uint32_t kept=core_revision(id);
        pick(id,current);ticks(40u);
        assert(frames==frames_before && copies==copies_before && memory[0]==want_photo && memory[1]==want_video); /* nothing written */
        assert(core_revision(id)!=kept && revision[i]==core_revision(id) && core_control(id)->value==current); /* republished once */
        toggle(0x10u,!current); /* and the next real change on the same row still writes */
        toggle(0x10u,current);
    }
    /* 5. a pick from a view older than the row's last publication is not written; the row is republished and stays responsive */
    {
        uint32_t i=index_of(0x20u),id=SP_AF_ROW+i,current=core_control(id)->value,frames_before=frames,copies_before=copies;
        uint32_t kept=core_revision(id),status_kept=core_revision(SP_AF_STATUS);
        assert(pick_with(id,!current,kept-1u)==FX_OK);ticks(40u); /* the core applied the stale pick to the row ... */
        assert(frames==frames_before && copies==copies_before && memory[0]==want_photo && memory[1]==want_video); /* ... nothing was written */
        assert(core_control(id)->value==current && core_revision(id)>kept && revision[i]==core_revision(id)); /* ... the row shows the model again */
        assert(core_revision(SP_AF_STATUS)==status_kept); /* and the status row is not republished */
        toggle(0x20u,!current);toggle(0x20u,current);
    }
    /* 6. garbage words are filtered on read and never rewritten: all ones shows every row on, all-zero every row off */
    reset(0xFFFFFFFFu,0xFFFFFFFFu,REQUIRED_CAPS);boot();
    assert(copies==1u && frames==0u && photo==SP_AF_PHOTO_BITS && video==SP_AF_VIDEO_BITS);
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)assert(core_control(SP_AF_ROW+i)->value==1u);
    assert(on_bits()==(SP_AF_PHOTO_BITS|SP_AF_VIDEO_BITS) && !strcmp(shown_status(),"照片 05FF / 视频 06F1") && memory[0]==0xFFFFFFFFu);
    want_photo=SP_AF_PHOTO_BITS;want_video=SP_AF_VIDEO_BITS;toggle(0x1u,0u);
    assert(memory[0]==0x5FEu && memory[1]==0x6F0u);
    reset(0u,0u,REQUIRED_CAPS);boot();
    assert(copies==1u && frames==0u && on_bits()==0u && !strcmp(shown_status(),"照片 0000 / 视频 0000")); /* all-zero is a legal value */
    want_photo=0u;want_video=0u;toggle(0x400u,1u);assert(memory[0]==0x400u && memory[1]==0x400u);
    /* 7. a bit set in one domain only shows on; one pick clears both */
    reset(0x10u,0u,REQUIRED_CAPS);boot();assert(core_control(SP_AF_ROW+index_of(0x10u))->value==1u && on_bits()==0x10u);
    want_photo=0x10u;want_video=0u;toggle(0x10u,0u);assert(frame_photo==0u && frame_video==0u && on_bits()==0u);
    /* 8. a refused write disables the page; the core's rows show the model, not the refused pick */
    reset(SEED_PHOTO,SEED_VIDEO,REQUIRED_CAPS);boot();refuse_write=1u;
    pick(SP_AF_ROW,1u);ticks(60u);
    assert(unavailable && frames==1u && copies==2u && stage==POLL && memory[0]==SEED_PHOTO && memory[1]==SEED_VIDEO);
    assert(!strcmp(shown_status(),"功能未准备完成"));check_rows(0u);
    assert(core_control(SP_AF_ROW)->value==0u && photo==SEED_PHOTO); /* single point is still off in the model and on the page */
    assert(pick_with(SP_AF_ROW+index_of(0x10u),0u,core_revision(SP_AF_ROW+index_of(0x10u)))==FX_EMPTY); /* disabled rows take no input */
    ticks(30u);assert(frames==1u && stage==POLL);
    /* 9. without FX_SDK_NATIVE the real declare_binding refuses: a disabled page, nothing read or written */
    reset(SEED_PHOTO,SEED_VIDEO,REQUIRED_CAPS&~(uint32_t)FX_SDK_NATIVE);boot();
    assert(unavailable && owner.binding_count==0u && !copies && !frames);
    assert(!strcmp(shown_status(),"功能未准备完成"));check_rows(0u);
    assert(pick_with(SP_AF_ROW,1u,core_revision(SP_AF_ROW))==FX_EMPTY);ticks(30u);assert(!frames && !copies && stage==POLL);
    /* 10. Ruling T7-2: the settings block restored the record between the module's last read and the next pick.
     * Every pick reads first and changes only its own bit on the words it just read. */
    reset(SEED_PHOTO,SEED_VIDEO,REQUIRED_CAPS);boot(); /* the page shows 0x5F0/0x6F0: single point off, the rest on */
    toggle_restored(0x1u,1u,0x000u,0x000u,0u);          /* the flash copy is all-off: setting single point must not bring the stale 0x5F0/0x6F0 back */
    assert(want_photo==0x001u && want_video==0x001u && on_bits()==0x001u);
    toggle_restored(0x10u,1u,0x5FFu,0x6F1u,0u);         /* the flash copy is all-on: the fresh words already hold the pick and are carried unchanged */
    assert(want_photo==0x5FFu && want_video==0x6F1u && on_bits()==0x7FFu);
    toggle_restored(0x10u,0u,0x001u,0x001u,0u);         /* the flash copy lost every other bit: clearing wide (S) must not re-create them */
    assert(want_photo==0x001u && want_video==0x001u && on_bits()==0x001u);
    toggle_restored(0x100u,1u,0x5FFu,0x6F1u,0u);        /* a photo-only row: the video word is carried as read */
    assert(want_photo==0x5FFu && want_video==0x6F1u);
    toggle_restored(0x200u,0u,0x001u,0x001u,0u);        /* a video-only row: the photo word is carried as read */
    assert(want_photo==0x001u && want_video==0x001u && on_bits()==0x001u);
    toggle_restored(0x400u,1u,0xFFFFFFFFu,0xDEADBEEFu,0u);     /* the flash copy is garbage: the fresh words are filtered before the bit changes */
    assert(want_photo==0x5FFu && want_video==0x6E1u && on_bits()==0x7FFu);
    toggle_restored(0x10u,0u,SEED_PHOTO,SEED_VIDEO,1u); /* the handler refuses: the page shows the restored words, nothing is written */
    assert(frames==7u && want_photo==SEED_PHOTO && want_video==SEED_VIDEO && on_bits()==0x7F0u);
    /* 11. the read contract against the real core, without the module: a table is read with op
     * FX_BIND_COPY (arg[2] offset, arg[3] count) and cannot be called or stored through */
    reset(SEED_PHOTO,SEED_VIDEO,REQUIRED_CAPS); /* seeds the mask words; the module itself is not booted here */
    assert(fx_platform_init(&probe_owner,&platform,7u,5u,REQUIRED_CAPS)==FX_OK);
    FxServiceReply d=probe_request(FX_BIND_DECLARE,&sp_af_mask_binding,sizeof(sp_af_mask_binding),0u,0u,0u);
    assert(d.result==FX_OK && d.value[0]==1u); /* the module's own declaration passes the real declare_binding */
    FxServiceReply o=probe_request(FX_BIND_OPEN,sp_af_mask_binding.name,64u,1u,0u,0u);
    assert(o.result==FX_OK && o.value[0] && o.value[1]==FX_BIND_TABLE && o.value[2]==FX_CALL_BYTES && o.value[3]==FX_BIND_READ);
    uint64_t lease=o.value[0];
    FxServiceReply c=probe_request(FX_BIND_COPY,0,0u,lease,0u,8u);
    assert(c.result==FX_OK && c.bytes==8u && !memcmp(c.data,memory,8u)); /* the words come back in memory order */
    c=probe_request(FX_BIND_COPY,0,0u,lease,4u,4u);assert(c.result==FX_OK && c.bytes==4u && !memcmp(c.data,memory+1,4u));
    assert(probe_request(FX_BIND_COPY,0,0u,lease,0u,12u).result==FX_BOUNDS); /* past the 8-byte table */
    assert(probe_request(FX_BIND_COPY,0,0u,lease,9u,1u).result==FX_BOUNDS);
    assert(probe_request(FX_BIND_CALL,0,0u,lease,FX_BIND_COPY,8u).result==FX_CAPABILITY); /* a subop in arg[2] does not read a table */
    assert(probe_request(FX_BIND_STORE,0,0u,lease,0u,8u).result==FX_CAPABILITY); /* the binding is read-only */
    assert(copies==2u && frames==0u && memory[0]==SEED_PHOTO && memory[1]==SEED_VIDEO); /* the two good copies, no write */
    puts("PASS: sp_af frontend runs through the real service and platform dispatch: declares and opens both bindings, reads the table with FX_BIND_COPY and filters, every pick reads the words before one frame changes only its row's bit and reads back, dual-domain picks write both words, single-domain picks one, a restored record is never overwritten with stale bits, stale and repeated picks keep the rows responsive, refused services disable the page without writing");
    return 0;
}
