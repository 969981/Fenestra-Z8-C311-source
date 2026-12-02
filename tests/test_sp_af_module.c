/* Explicit synthetic copied service transport for the sp_af frontend; no device.
 *
 * The transport mirrors src/services.c (sequence, generation and capability
 * gates), src/platform.c (declare/open/copy/call_frame admission, put, input
 * and reply shapes) and nativepacks/sp_af/write_handler.S (filter, direct
 * write, filtered pair back). tests/test_sp_af_module_core.c runs the same
 * module through those real sources; this fixture adds what the real core
 * cannot produce on demand: a deferred write and every refusal at each step.
 * Run without arguments for the behaviour checks and with --dump to print the
 * module's constant tables for the host test. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef SP_AF_MODULE
#define SP_AF_MODULE "../modules/sp_af/module.c"
#endif
#include SP_AF_MODULE
/* what the component entry seeds on first boot (sp-af-arena.json init) and the module's required capabilities */
#define SEED_PHOTO 0x5F0u
#define SEED_VIDEO 0x6F0u
#define REQUIRED_CAPS 0x3F0000u
#define STATUS_LABEL "状态"
#define OFF_TEXT "关闭"
#define ON_TEXT "开启"
#define CONTROLS (SP_AF_STATUS+1u)
static FxServiceExchange wire;
static FxServiceModule api;
static FxUiControl controls[CONTROLS];      /* the core's control store, by id */
static uint32_t core_revisions[CONTROLS];   /* src/platform.c: one revision per control */
static uint32_t published[CONTROLS];        /* 1 once the control exists in the store */
static FxUiEvent input;
static uint32_t input_waiting,last_sequence,ui_revision,put_count,poll_count;
static FxResult poll_result;                /* the provider's answer to the next poll */
/* the two mask words as the camera holds them, and what the handler received */
static uint32_t memory_photo,memory_video,want_photo,want_video;
static uint32_t copies,frames,declares,opens,calls_on_table;
static uint64_t frame_photo,frame_video;
static uint32_t defer_count,deny_declare,deny_open,fail_write,deferred_seen,defer_saved,deny_copy;
static FxServiceRequest deferred;
static FxResult last_result;
/* the camera side in call order: every copy with the words it returned, every frame with the words it carried */
enum {OP_COPY=1u,OP_FRAME=2u};
static struct {uint32_t kind,a,b;} log[512];
static uint32_t log_n;
static void logged(uint32_t kind,uint32_t a,uint32_t b) {assert(log_n<512u);log[log_n].kind=kind;log[log_n].a=a;log[log_n].b=b;++log_n;}
enum {MASK_TOKEN=0x30001u,WRITE_TOKEN=0x30002u};
/* the two declared bindings as the core stores them (FxNamedBinding of fenestra_binding_store.h) */
static FxNamedBinding declared[2];
static char declared_names[2][64]; /* the core copies a declared name into its own store */

static const FxNamedBinding *binding_of(uint64_t token) {
    if(token==MASK_TOKEN)return &declared[0];
    if(token==WRITE_TOKEN)return &declared[1];
    return 0;
}
static void admit_put(const FxUiControl *c) {
    /* the admission of src/platform.c put() */
    assert(c->abi==FX_PLATFORM_ABI && c->bytes==sizeof(*c) && c->id && c->kind>=FX_UI_PAGE && c->kind<=FX_UI_DOCUMENT);
    assert(!(c->flags&~7u) && c->label[0] && c->label[FX_UI_TEXT-1u]==0 && c->text[FX_UI_TEXT-1u]==0);
    assert(c->option_count<=FX_UI_OPTIONS);
    for(uint32_t i=0u;i<c->option_count;++i)assert(c->options[i][0] && c->options[i][31u]==0);
    if(c->kind==FX_UI_CHOICE)assert(c->option_count && c->value<c->option_count);
    assert(!c->parent || published[c->parent-1u]); /* a child needs its published page (control()) */
    if(published[c->id-1u]) {assert(controls[c->id-1u].kind==c->kind && controls[c->id-1u].parent==c->parent);} /* else FX_STATE */
}
static void step(void) {
    assert(fenestra_module_entry(&api.base)==0);
    if(!client.pending)return;
    FxServiceRequest *q=&wire.request;
    assert(q->sequence==last_sequence+1u && q->generation==api.generation);last_sequence=q->sequence; /* fx_service_dispatch */
    FxServiceReply r={.sequence=q->sequence,.result=FX_OK};
    if(q->operation==FX_S_LIFECYCLE) {
        assert(api.capabilities&FX_SDK_QUERY && q->arg[0]==FX_LIFE_CONFIGURE && q->arg[1]==FX_MODULE_EXTENSION && !q->bytes);
    } else if(q->operation==FX_S_UI) {
        assert(api.capabilities&FX_SDK_MENU);
        if(q->arg[0]==FX_UI_PUT) {
            FxUiControl c;memcpy(&c,q->data,sizeof(c));
            assert(q->bytes==sizeof(c) && !q->arg[1] && !q->arg[2] && !q->arg[3]);
            admit_put(&c);
            controls[c.id-1u]=c;published[c.id-1u]=1u;r.value[0]=++ui_revision;core_revisions[c.id-1u]=ui_revision;r.value[1]=0u;++put_count;
        } else {
            assert(q->arg[0]==FX_UI_POLL && !q->bytes);++poll_count;r.result=poll_result;poll_result=FX_EMPTY;
            if(r.result==FX_OK){assert(input_waiting);r.bytes=sizeof(input);memcpy(r.data,&input,sizeof(input));input_waiting=0;}
        }
    } else {
        assert(q->operation==FX_S_PLATFORM && (api.capabilities&FX_SDK_BINDING));
        if(q->arg[0]==FX_BIND_DECLARE) {
            assert(api.capabilities&FX_SDK_NATIVE); /* declare_binding refuses without it */
            FxBindingInfo d;memcpy(&d,q->data,sizeof(d));
            assert(q->bytes==sizeof(d) && !q->arg[1] && !q->arg[2] && !q->arg[3]);
            /* the admission of src/platform.c declare_binding */
            assert(d.version && !d.reserved && !d.available && d.address && !(d.flags&~7u) && !(d.capabilities&~api.capabilities));
            for(uint32_t i=0u;i<16u;++i)assert(!d.original[i]);
            if(d.kind==FX_BIND_FUNCTION)assert((d.abi==FX_CALL_U64_8 || d.abi==FX_CALL_AAPCS64) && !d.bytes && !(d.address&3u));
            else assert(d.kind==FX_BIND_TABLE && d.abi==FX_CALL_BYTES && d.bytes && (d.flags&(FX_BIND_READ|FX_BIND_WRITE)));
            assert(declares<2u); /* a second declaration of the same name would be FX_STATE */
            if(declares==0u)assert(!memcmp(&d,&sp_af_mask_binding,sizeof(d)));else assert(!memcmp(&d,&sp_af_write_binding,sizeof(d)));
            memcpy(declared_names[declares],d.name,64u);declared[declares].name=declared_names[declares];declared[declares].kind=d.kind;declared[declares].abi=d.abi;declared[declares].version=d.version;
            declared[declares].flags=d.flags;declared[declares].capabilities=d.capabilities;declared[declares].bytes=d.bytes;declared[declares].address=d.address;
            r.value[0]=(uint64_t)declares; /* the core answers with the binding index */
            if(deny_declare)r.result=FX_CAPABILITY;
            ++declares;
        } else if(q->arg[0]==FX_BIND_OPEN) {
            const char *name=(const char *)q->data;
            assert(q->bytes==64u && q->arg[2]<=1u && !q->arg[3]);
            assert(opens<2u);
            const FxNamedBinding *b=0;
            for(uint32_t i=0u;i<declares;++i)if(!strcmp(declared[i].name,name))b=&declared[i];
            if(!b)r.result=FX_CAPABILITY; /* find_binding: unknown name */
            else if(deny_open)r.result=FX_CAPABILITY;
            else if(q->arg[1]!=b->version)r.result=FX_CAPABILITY;
            else {r.value[0]=b->kind==FX_BIND_TABLE?MASK_TOKEN:WRITE_TOKEN;r.value[1]=b->kind;r.value[2]=b->abi;r.value[3]=b->flags;}
            ++opens;
        } else if(q->arg[0]==FX_BIND_COPY || q->arg[0]==FX_BIND_STORE) {
            /* src/platform.c binding(): arg[1] lease, arg[2] offset, arg[3] count */
            const FxNamedBinding *b=binding_of(q->arg[1]);uint64_t offset=q->arg[2],count=q->arg[3];
            if(!b)r.result=FX_STALE; /* lease(): an unknown token */
            else if(b->kind!=FX_BIND_TABLE || !count || offset>b->bytes || count>b->bytes-offset)r.result=FX_BOUNDS;
            else {
                assert(q->arg[0]==FX_BIND_COPY && (b->flags&FX_BIND_READ) && !q->bytes); /* STORE would be FX_CAPABILITY: read-only */
                assert(offset==0u && count==8u); /* the two words, in memory order */
                if(deny_copy) {--deny_copy;r.result=FX_CAPABILITY;} /* the lease or the owner went away: FX_CAPABILITY */
                else {uint32_t raw[2]={memory_photo,memory_video};memcpy(r.data,raw,8);r.bytes=8u;++copies;logged(OP_COPY,memory_photo,memory_video);}
            }
        } else {
            /* FX_BIND_CALL: whatever sits in arg[2] and arg[3], a table binding is refused before anything else */
            assert(q->arg[0]==FX_BIND_CALL);
            const FxNamedBinding *b=binding_of(q->arg[1]);
            if(b && b->kind!=FX_BIND_FUNCTION) {++calls_on_table;r.result=FX_CAPABILITY;} /* fx_platform_prepare_native refuses a table */
            else {
            assert(b && b==&declared[1] && !q->arg[2] && !q->arg[3]); /* the subop layout of a function call: no subop, no length */
            FxNativeCallFrame frame;memcpy(&frame,q->data,sizeof(frame));
            assert(q->bytes==sizeof(frame) && frame.abi==1u && frame.bytes==sizeof(frame) && !frame.flags && !frame.stack_bytes && !frame.reserved);
            for(uint32_t i=2u;i<9u;++i)assert(!frame.integer[i]);
            const uint8_t *bytes=(const uint8_t *)&frame; /* the vector, stack and vector-result areas stay zero */
            for(uint32_t i=96u;i<sizeof(frame.vector)+sizeof(frame.stack)+96u;++i)assert(!bytes[i]);
            for(uint32_t i=496u;i<sizeof(frame);++i)assert(!bytes[i]);
            frame_photo=frame.integer[0];frame_video=frame.integer[1];++frames;logged(OP_FRAME,(uint32_t)frame.integer[0],(uint32_t)frame.integer[1]);
            if(defer_count) {
                /* the deferred request is retried with a new sequence and identical contents */
                if(!defer_saved){deferred=*q;defer_saved=1u;}
                else {assert(q->sequence!=deferred.sequence && q->bytes==deferred.bytes && !memcmp(q->arg,deferred.arg,sizeof(q->arg)) && !memcmp(q->data,deferred.data,q->bytes));deferred.sequence=q->sequence;}
                --defer_count;++deferred_seen;r.result=FX_BUSY;r.reserved=FX_SERVICE_DEFERRED;
            } else if(fail_write) r.result=FX_STATE;
            else {
                /* nativepacks/sp_af/write_handler.S: AND with the bit sets, direct-write both words, return the pair */
                memory_photo=(uint32_t)frame.integer[0]&SP_AF_PHOTO_BITS;memory_video=(uint32_t)frame.integer[1]&SP_AF_VIDEO_BITS;
                r.value[0]=memory_photo;r.value[1]=memory_video;frame.result[0]=memory_photo;frame.result[1]=memory_video;
                memcpy(r.data,&frame,sizeof(frame));r.bytes=sizeof(frame);
            }
            }
        }
    }
    wire.reply=r;last_result=r.result;
}
static void ticks(uint32_t n){for(uint32_t i=0u;i<n;++i)step();}
static void reset(uint32_t seed_photo,uint32_t seed_video) {
    client=(FxSdkClient){0};stage=unavailable=row_index=photo=video=0u;mask_binding=write_binding=0u;
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)revision[i]=shown[i]=0u;
    wire=(FxServiceExchange){0};memset(controls,0,sizeof(controls));memset(core_revisions,0,sizeof(core_revisions));memset(published,0,sizeof(published));
    memset(declared,0,sizeof(declared));memset(declared_names,0,sizeof(declared_names));
    api=(FxServiceModule){.base={.bytes=sizeof(api)},.service_abi=FX_SERVICE_ABI,.owner=9u,.generation=5u,
        .capabilities=REQUIRED_CAPS,.exchange=&wire};
    last_sequence=ui_revision=input_waiting=put_count=poll_count=0u;poll_result=FX_EMPTY;
    memory_photo=seed_photo;memory_video=seed_video;want_photo=seed_photo;want_video=seed_video;
    copies=frames=declares=opens=calls_on_table=put_count=log_n=0u;frame_photo=frame_video=0u;
    defer_count=deny_declare=deny_open=fail_write=deferred_seen=defer_saved=deny_copy=0u;deferred=(FxServiceRequest){0};
}
/* a change on a visible, enabled row: the event carries the revision the user saw, then the core applies the
 * value to the row and bumps its revision (src/platform.c input) whatever the module does with the event */
static void change(uint32_t id,uint32_t value,uint32_t seen_revision) {
    assert(published[id-1u] && (controls[id-1u].flags&(FX_UI_ENABLED|FX_UI_VISIBLE))==(FX_UI_ENABLED|FX_UI_VISIBLE));
    assert(value<controls[id-1u].option_count);
    input=(FxUiEvent){.control=id,.event=FX_INPUT_CHANGE,.value=value,.reserved=seen_revision};input_waiting=1;poll_result=FX_OK;
    controls[id-1u].value=value;core_revisions[id-1u]=++ui_revision;
}
static void choose(uint32_t id,uint32_t value) {change(id,value,core_revisions[id-1u]);}
static void boot(void){ticks(60u);assert(stage==POLL);}
static uint32_t index_of(uint32_t bit){for(uint32_t i=0u;i<SP_AF_ROWS;++i)if(sp_af_rows[i].bit==bit)return i;assert(0);return 0u;}
static uint32_t on_bits(void) {
    uint32_t mask=0u;
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)if(controls[SP_AF_ROW+i-1u].value)mask|=sp_af_rows[i].bit;
    return mask;
}
static const char *shown_status(void){return controls[SP_AF_STATUS-1u].text;}
static void check_status(void) {
    char expect[FX_UI_TEXT];
    snprintf(expect,sizeof(expect),"照片 %04X / 视频 %04X",memory_photo,memory_video);
    assert(!strcmp(shown_status(),expect));
}
static void check_rows(uint32_t enabled) {
    for(uint32_t i=0u;i<SP_AF_ROWS;++i) {
        const FxUiControl *c=&controls[SP_AF_ROW+i-1u];
        assert(c->id==SP_AF_ROW+i && c->kind==FX_UI_CHOICE && c->option_count==2u && !c->text[0]);
        assert((c->flags&FX_UI_VISIBLE) && ((c->flags&FX_UI_ENABLED)?1u:0u)==enabled);
        assert(!strcmp(c->label,sp_af_rows[i].label) && !strcmp(c->options[0],OFF_TEXT) && !strcmp(c->options[1],ON_TEXT));
        assert(revision[i]==core_revisions[SP_AF_ROW+i-1u]); /* the stamp the module expects is the row's real revision */
    }
    assert(controls[SP_AF_STATUS-1u].kind==FX_UI_ACTION && !(controls[SP_AF_STATUS-1u].flags&FX_UI_ENABLED));
    assert(!strcmp(controls[SP_AF_STATUS-1u].label,STATUS_LABEL));
}
/* one toggle of `bit` to `value`: the module reads the words, sends exactly one frame with the camera's words
 * changed in that row's bit only, then reads back; only that row and the status row get a new revision */
static void toggle(uint32_t bit,uint32_t value) {
    uint32_t i=index_of(bit),id=SP_AF_ROW+i,frames_before=frames,copies_before=copies,log_before=log_n;
    uint32_t kept[SP_AF_ROWS],status_kept=core_revisions[SP_AF_STATUS-1u];
    for(uint32_t k=0u;k<SP_AF_ROWS;++k)kept[k]=core_revisions[SP_AF_ROW+k-1u];
    uint32_t p=sp_af_rows[i].photo_mode?bit:0u,v=sp_af_rows[i].video_mode?bit:0u;
    uint32_t fresh_photo=memory_photo,fresh_video=memory_video;
    if(value){want_photo|=p;want_video|=v;}else{want_photo&=~p;want_video&=~v;}
    assert(controls[id-1u].value!=value);
    choose(id,value);ticks(40u);
    assert(stage==POLL && frames==frames_before+1u && copies==copies_before+2u);
    assert(log_n==log_before+3u); /* read, write, read back: the read comes before every write */
    assert(log[log_before].kind==OP_COPY && log[log_before].a==fresh_photo && log[log_before].b==fresh_video);
    assert(log[log_before+1u].kind==OP_FRAME && log[log_before+1u].a==want_photo && log[log_before+1u].b==want_video);
    assert(log[log_before+2u].kind==OP_COPY && log[log_before+2u].a==want_photo && log[log_before+2u].b==want_video);
    assert(frame_photo==want_photo && frame_video==want_video); /* both words, or the one domain the row covers */
    assert(memory_photo==want_photo && memory_video==want_video);
    assert(controls[id-1u].value==value && core_revisions[id-1u]!=kept[i] && core_revisions[SP_AF_STATUS-1u]!=status_kept);
    for(uint32_t k=0u;k<SP_AF_ROWS;++k)if(k!=i)assert(core_revisions[SP_AF_ROW+k-1u]==kept[k]); /* no other row is republished */
    assert(on_bits()==((want_photo|want_video)&(SP_AF_PHOTO_BITS|SP_AF_VIDEO_BITS)));
    check_status();check_rows(1u);
}
/* Ruling T7-2: the settings block restored the whole record from its flash copy between the module's last read
 * and this pick. The module must read first, then change only its own bit on the words it just read; the stale
 * model must not write its old bits back. `refuse` makes the handler refuse the frame. */
static void toggle_restored(uint32_t bit,uint32_t value,uint32_t restored_photo,uint32_t restored_video,uint32_t refuse) {
    uint32_t i=index_of(bit),id=SP_AF_ROW+i,frames_before=frames,copies_before=copies,log_before=log_n;
    uint32_t p=sp_af_rows[i].photo_mode?bit:0u,v=sp_af_rows[i].video_mode?bit:0u;
    assert(memory_photo==want_photo && memory_video==want_video); /* the model was the camera's state until now */
    memory_photo=restored_photo;memory_video=restored_video; /* the restore writer puts the flash copy back as it is */
    uint32_t fresh_photo=memory_photo,fresh_video=memory_video; /* what the module's read returns */
    uint32_t clean_photo=fresh_photo&SP_AF_PHOTO_BITS,clean_video=fresh_video&SP_AF_VIDEO_BITS; /* what its filter keeps */
    uint32_t expect_photo=value?(clean_photo|p):(clean_photo&~p),expect_video=value?(clean_video|v):(clean_video&~v);
    uint32_t puts_before=put_count;
    assert(controls[id-1u].value!=value);
    fail_write=refuse;choose(id,value);ticks(60u);
    /* read, frame, and (only when the frame was accepted) the read-back */
    assert(stage==POLL && frames==frames_before+1u && copies==copies_before+(refuse?1u:2u) && log_n==log_before+(refuse?2u:3u));
    assert(log[log_before].kind==OP_COPY && log[log_before].a==fresh_photo && log[log_before].b==fresh_video);
    assert(log[log_before+1u].kind==OP_FRAME && log[log_before+1u].a==expect_photo && log[log_before+1u].b==expect_video);
    if(!refuse)assert(log[log_before+2u].kind==OP_COPY);
    assert(frame_photo==expect_photo && frame_video==expect_video); /* only this row's bit changed on the fresh words */
    assert(photo==memory_photo && video==memory_video); /* the model is the camera's state again, refused or not */
    if(refuse) {
        assert(unavailable && put_count>puts_before && !strcmp(shown_status(),"功能未准备完成"));
        assert(memory_photo==restored_photo && memory_video==restored_video); /* the refused frame wrote nothing */
        want_photo=clean_photo;want_video=clean_video;check_rows(0u); /* the page shows the filtered fresh words */
    } else {
        assert(memory_photo==expect_photo && memory_video==expect_video);
        want_photo=expect_photo;want_video=expect_video;
    }
    for(uint32_t k=0u;k<SP_AF_ROWS;++k)assert(controls[SP_AF_ROW+k-1u].value==((sp_af_rows[k].bit&(want_photo|want_video))?1u:0u)); /* the page shows the camera */
    if(!refuse)check_status(); /* a refused page shows the unavailable text instead */
    fail_write=0u;
}
static void dump(void) {
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)
        printf("row index=%u bit=%#x photo_mode=%u video_mode=%u sub_mode=%u text=%#x label=%s\n",i,sp_af_rows[i].bit,
            sp_af_rows[i].photo_mode,sp_af_rows[i].video_mode,sp_af_rows[i].sub_mode,sp_af_rows[i].text,sp_af_rows[i].label);
    const FxBindingInfo *b[2]={&sp_af_mask_binding,&sp_af_write_binding};
    for(uint32_t i=0u;i<2u;++i) {
        uint64_t original=0u;for(uint32_t j=0u;j<16u;++j)original|=b[i]->original[j];
        printf("binding name=%s kind=%u abi=%u version=%u flags=%u capabilities=%#x bytes=%u address=%#llx available=%u reserved=%u original=%#llx\n",
            b[i]->name,b[i]->kind,b[i]->abi,b[i]->version,b[i]->flags,b[i]->capabilities,b[i]->bytes,(unsigned long long)b[i]->address,
            b[i]->available,b[i]->reserved,(unsigned long long)original);
    }
    printf("limits photo_bits=%#x video_bits=%#x rows=%u page=%u row_id=%u status=%u\n",SP_AF_PHOTO_BITS,SP_AF_VIDEO_BITS,SP_AF_ROWS,SP_AF_PAGE,SP_AF_ROW,SP_AF_STATUS);
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--dump")){dump();return 0;}
    assert(argc==1);
    /* 1. first boot with the component entry's seeds: declare, open, read once through the TABLE binding, publish, poll */
    reset(SEED_PHOTO,SEED_VIDEO);boot();
    assert(declares==2u && opens==2u && copies==1u && frames==0u && calls_on_table==0u && mask_binding==MASK_TOKEN && write_binding==WRITE_TOKEN);
    assert(!strcmp(declared[0].name,"sp_af.mask") && declared[0].address==SP_AF_MASK_ADDRESS && declared[0].bytes==8u);
    assert(!strcmp(declared[1].name,"sp_af.write") && declared[1].address==SP_AF_HANDLER_ADDRESS && declared[1].abi==FX_CALL_AAPCS64);
    assert(!strcmp(controls[0].label,"单点AF拍摄对象侦测") && controls[0].kind==FX_UI_PAGE && !controls[0].parent && (controls[0].flags&(FX_UI_VISIBLE|FX_UI_ENABLED)));
    check_rows(1u);
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)assert(controls[SP_AF_ROW+i-1u].value==((sp_af_rows[i].bit&(want_photo|want_video))?1u:0u));
    assert(on_bits()==0x7F0u && photo==SEED_PHOTO && video==SEED_VIDEO); /* 3/4/6/C/D + 3D + subject-tracking + auto */
    check_status();
    uint32_t before_copies=copies,before_puts=put_count,before_polls=poll_count;
    ticks(30u);assert(copies==before_copies && frames==0u && put_count==before_puts && poll_count==before_polls+30u); /* idle: polls only */
    /* 2. every dual-domain row sets or clears both words in one frame (0x1 is off, the other five on at boot) */
    static const uint32_t dual[]={0x1u,0x10u,0x20u,0x40u,0x80u,0x400u};
    for(uint32_t k=0u;k<6u;++k){assert(sp_af_rows[index_of(dual[k])].photo_mode && sp_af_rows[index_of(dual[k])].video_mode);toggle(dual[k],!controls[SP_AF_ROW+index_of(dual[k])-1u].value);}
    assert(want_photo==0x101u && want_video==0x201u); /* single point on, the five stock modes off, in both words */
    for(uint32_t k=0u;k<6u;++k)toggle(dual[k],!controls[SP_AF_ROW+index_of(dual[k])-1u].value);
    assert(want_photo==0x5F0u && want_video==0x6F0u);
    /* 3. photo-only rows touch the photo word only; the video-only row the video word only */
    static const uint32_t photo_only[]={0x2u,0x4u,0x8u,0x100u};
    uint32_t video_before=want_video,photo_before=want_photo;
    for(uint32_t k=0u;k<4u;++k){assert(sp_af_rows[index_of(photo_only[k])].photo_mode && !sp_af_rows[index_of(photo_only[k])].video_mode);toggle(photo_only[k],!controls[SP_AF_ROW+index_of(photo_only[k])-1u].value);}
    assert(want_video==video_before && want_photo==(photo_before^0x10Eu));
    for(uint32_t k=0u;k<4u;++k)toggle(photo_only[k],!controls[SP_AF_ROW+index_of(photo_only[k])-1u].value);
    assert(want_photo==photo_before && want_video==video_before);
    assert(!sp_af_rows[index_of(0x200u)].photo_mode && sp_af_rows[index_of(0x200u)].video_mode);
    toggle(0x200u,0u);assert(want_photo==photo_before && want_video==(video_before&~0x200u));
    toggle(0x200u,1u);assert(want_photo==photo_before && want_video==video_before);
    /* 4. choosing the shown value again bumps the row's revision; the module republishes the row and it stays responsive */
    {
        uint32_t i=index_of(0x10u),id=SP_AF_ROW+i,current=controls[id-1u].value,kept=core_revisions[id-1u];
        uint32_t frames_before=frames,copies_before=copies,status_kept=core_revisions[SP_AF_STATUS-1u];
        choose(id,current);ticks(40u);
        assert(frames==frames_before && copies==copies_before && memory_photo==want_photo && memory_video==want_video); /* nothing written, nothing re-read */
        assert(core_revisions[id-1u]!=kept && revision[i]==core_revisions[id-1u] && controls[id-1u].value==current); /* the row was republished once */
        assert(core_revisions[SP_AF_STATUS-1u]==status_kept); /* and the status row was not */
        toggle(0x10u,!current);toggle(0x10u,current); /* the next real change on the same row still writes */
    }
    /* 5. a pick from a view older than the row's last publication is not written; the row is republished and stays responsive */
    {
        uint32_t i=index_of(0x20u),id=SP_AF_ROW+i,current=controls[id-1u].value,kept=core_revisions[id-1u];
        uint32_t frames_before=frames,copies_before=copies,status_kept=core_revisions[SP_AF_STATUS-1u];
        change(id,!current,kept-1u);ticks(40u); /* the core applied the stale pick to its row ... */
        assert(frames==frames_before && copies==copies_before && memory_photo==want_photo && memory_video==want_video); /* ... nothing was written */
        assert(controls[id-1u].value==current && core_revisions[id-1u]>kept && revision[i]==core_revisions[id-1u]); /* ... and the row shows the model again */
        assert(core_revisions[SP_AF_STATUS-1u]==status_kept);
        toggle(0x20u,!current);toggle(0x20u,current);
    }
    /* 6. events that are not a change on a live row never write: other kinds, foreign controls, out-of-range values */
    uint32_t frames_before=frames,copies_before=copies,puts_before=put_count;
    input=(FxUiEvent){.control=SP_AF_PAGE,.event=FX_INPUT_CHANGE,.value=0u,.reserved=ui_revision};input_waiting=1;poll_result=FX_OK;ticks(30u);
    input=(FxUiEvent){.control=SP_AF_STATUS,.event=FX_INPUT_CHANGE,.value=1u,.reserved=ui_revision};input_waiting=1;poll_result=FX_OK;ticks(30u);
    input=(FxUiEvent){.control=SP_AF_STATUS+1u,.event=FX_INPUT_CHANGE,.value=1u,.reserved=ui_revision};input_waiting=1;poll_result=FX_OK;ticks(30u);
    input=(FxUiEvent){.control=SP_AF_ROW,.event=FX_INPUT_ACTIVATE,.value=1u,.reserved=core_revisions[SP_AF_ROW-1u]};input_waiting=1;poll_result=FX_OK;ticks(30u);
    input=(FxUiEvent){.control=SP_AF_ROW,.event=FX_INPUT_CHANGE,.value=2u,.reserved=core_revisions[SP_AF_ROW-1u]};input_waiting=1;poll_result=FX_OK;ticks(30u);
    input=(FxUiEvent){.control=0u,.event=FX_INPUT_CHANGE,.value=1u,.reserved=0u};input_waiting=1;poll_result=FX_OK;ticks(30u);
    assert(frames==frames_before && copies==copies_before && put_count==puts_before && stage==POLL && memory_photo==want_photo && memory_video==want_video);
    /* 7. a deferred write is retried unchanged and completes once */
    frames_before=frames;copies_before=copies;defer_count=3u;defer_saved=0u;log_n=0u;
    choose(SP_AF_ROW+index_of(0x10u),0u);ticks(60u);
    assert(frames==frames_before+4u && deferred_seen==3u && copies==copies_before+2u && stage==POLL);
    /* read, the frame deferred three times and sent unchanged each time, the frame, read back */
    assert(log_n==6u && log[0].kind==OP_COPY && log[1].kind==OP_FRAME && log[4].kind==OP_FRAME && log[5].kind==OP_COPY);
    for(uint32_t k=1u;k<5u;++k)assert(log[k].a==log[1].a && log[k].b==log[1].b);
    want_photo&=~0x10u;want_video&=~0x10u;
    assert(memory_photo==want_photo && memory_video==want_video && controls[SP_AF_ROW+index_of(0x10u)-1u].value==0u);
    toggle(0x10u,1u);
    /* 8. garbage words are filtered on read and never rewritten: 0xFFFFFFFF shows every row on, all-zero every row off */
    reset(0xFFFFFFFFu,0xFFFFFFFFu);boot();
    assert(copies==1u && frames==0u && photo==SP_AF_PHOTO_BITS && video==SP_AF_VIDEO_BITS);
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)assert(controls[SP_AF_ROW+i-1u].value==1u);
    assert(on_bits()==(SP_AF_PHOTO_BITS|SP_AF_VIDEO_BITS) && !strcmp(shown_status(),"照片 05FF / 视频 06F1") && memory_photo==0xFFFFFFFFu);
    want_photo=SP_AF_PHOTO_BITS;want_video=SP_AF_VIDEO_BITS;toggle(0x1u,0u);
    assert(memory_photo==0x5FEu && memory_video==0x6F0u && frame_photo==0x5FEu && frame_video==0x6F0u);
    reset(0u,0u);boot();
    assert(copies==1u && frames==0u && on_bits()==0u && !strcmp(shown_status(),"照片 0000 / 视频 0000")); /* all-zero is a legal value */
    want_photo=0u;want_video=0u;toggle(0x400u,1u);assert(frame_photo==0x400u && frame_video==0x400u);
    /* 9. a bit set in one domain only shows on; one toggle clears both */
    reset(0x10u,0u);boot();assert(controls[SP_AF_ROW+index_of(0x10u)-1u].value==1u && on_bits()==0x10u);
    want_photo=0x10u;want_video=0u;toggle(0x10u,0u);assert(frame_photo==0u && frame_video==0u && on_bits()==0u);
    /* 10. a refused declaration or open publishes a disabled page; nothing is read or written */
    reset(SEED_PHOTO,SEED_VIDEO);deny_declare=1u;boot();
    assert(unavailable && declares==1u && !opens && !copies && !frames);
    assert(!strcmp(controls[0].label,"单点AF拍摄对象侦测") && !strcmp(shown_status(),"功能未准备完成"));
    check_rows(0u);
    ticks(30u);assert(!frames && !copies && stage==POLL); /* disabled rows take no input, so no event can arrive */
    reset(SEED_PHOTO,SEED_VIDEO);deny_open=1u;boot();
    assert(unavailable && declares==2u && opens==1u && !copies && !frames && !strcmp(shown_status(),"功能未准备完成"));
    check_rows(0u);
    /* 11. a refused write disables the page instead of faulting the module; the model keeps the camera's words */
    reset(SEED_PHOTO,SEED_VIDEO);boot();fail_write=1u;choose(SP_AF_ROW,1u);ticks(60u);
    assert(unavailable && frames==1u && copies==2u && stage==POLL && memory_photo==SEED_PHOTO && memory_video==SEED_VIDEO);
    assert(photo==SEED_PHOTO && video==SEED_VIDEO && !strcmp(shown_status(),"功能未准备完成"));check_rows(0u);
    for(uint32_t i=0u;i<SP_AF_ROWS;++i)assert(controls[SP_AF_ROW+i-1u].value==((sp_af_rows[i].bit&(SEED_PHOTO|SEED_VIDEO))?1u:0u)); /* the page shows the camera's words */
    ticks(30u);assert(frames==1u && stage==POLL);
    /* 12. Ruling T7-2: the settings block restored the record between the module's last read and the next pick.
     * Every pick reads first and changes only its own bit on the words it just read. */
    reset(SEED_PHOTO,SEED_VIDEO);boot(); /* the page shows 0x5F0/0x6F0: single point off, the rest on */
    toggle_restored(0x1u,1u,0x000u,0x000u,0u);          /* the flash copy is all-off: setting single point must not bring the stale 0x5F0/0x6F0 back */
    assert(want_photo==0x001u && want_video==0x001u && on_bits()==0x001u);
    toggle_restored(0x10u,1u,0x5FFu,0x6F1u,0u);         /* the flash copy is all-on: the fresh words already hold the pick and are carried unchanged */
    assert(want_photo==0x5FFu && want_video==0x6F1u);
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
    /* the read before the write is refused: the page is disabled, the model and the camera keep their words */
    reset(SEED_PHOTO,SEED_VIDEO);boot();deny_copy=1u;
    {uint32_t copies0=copies,frames0=frames;choose(SP_AF_ROW,1u);ticks(60u);
     assert(unavailable && copies==copies0 && frames==frames0 && stage==POLL && memory_photo==SEED_PHOTO && memory_video==SEED_VIDEO);
     assert(photo==SEED_PHOTO && video==SEED_VIDEO && !strcmp(shown_status(),"功能未准备完成"));check_rows(0u);
     assert(controls[SP_AF_ROW-1u].value==0u);} /* single point was not switched on the page either */
    /* 13. the table is never called: every copy went out as FX_BIND_COPY */
    assert(calls_on_table==0u);
    puts("PASS: sp_af frontend declares and opens both bindings, reads the table with FX_BIND_COPY and filters, every pick reads the words before one frame changes only its row's bit and reads back, dual-domain rows write both words, single-domain rows one, a restored record is never overwritten with stale bits, repeated and stale picks keep the rows responsive, a deferred write is retried unchanged, refused services disable the page without a write");
    return 0;
}
