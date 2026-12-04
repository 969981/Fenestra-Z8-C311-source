/* SPDX-License-Identifier: GPL-3.0-only */
/* sp_af frontend: one two-value toggle per AF-area mode on the Z8Mouldes page.
 *
 * The photo and video detection masks at 0xA03D49D08 / 0xA03D49D0C are read
 * through a declared 8-byte TABLE binding and filtered by the legal bit sets
 * (photo 0x5FF, video 0x6F1). The read is one FX_S_PLATFORM request with
 * arg[0] = FX_BIND_COPY, arg[1] = the lease, arg[2] = 0 (offset) and
 * arg[3] = 8 (count), which is what src/platform.c binding() dispatches for a
 * table; a TABLE binding cannot be called (FX_BIND_CALL refuses it with
 * FX_CAPABILITY). Every toggle reads the two words again before it writes
 * (Ruling T7-2): the settings block's whole-record restore can rewrite both
 * words between two reads, so the write carries the words as the camera holds
 * them now with only the picked row's bit changed, never the bits of an older
 * read. The write goes through the slot's write handler at 0x409B04A0 with
 * one AAPCS64 call frame; the handler filters each word, direct-writes both
 * and returns the filtered pair, and the module reads back once more. There
 * is no master switch and no PUBLISH sanitize write (design 5.4). */
#include "fenestra_sdk.h"
#include "fenestra_memory.h"

enum {SP_AF_PHOTO_BITS=0x5FFu,SP_AF_VIDEO_BITS=0x6F1u,SP_AF_ROWS=11u};
#define SP_AF_MASK_ADDRESS UINT64_C(0xA03D49D08)
#define SP_AF_HANDLER_ADDRESS UINT64_C(0x409B04A0) /* slot 0x409B0000 + 0x4A0, the write handler of sp-af-arena.json */
enum {SP_AF_PAGE=1u,SP_AF_ROW=2u,SP_AF_STATUS=SP_AF_ROW+SP_AF_ROWS}; /* ids: the page, 11 rows, the status row */
enum {CONFIGURE,DECLARE_MASK,DECLARE_WRITE,OPEN_MASK,OPEN_WRITE,PAGE,READ,ROW,STATUS,POLL,REFRESH,WRITE};

typedef struct {uint32_t bit,photo_mode,video_mode,sub_mode,text;const char *label;} SpAfRow;
/* One row per detection bit, in bit order (host/data/sp-af-persist.json).
 * photo_mode and video_mode are the engine gate's AF-area mode numbers (w0)
 * that select the bit in that domain; 0 means the bit does not exist there.
 * Mode 2 selects 0x2/0x4/0x8 by its sub_mode 0/1/2. text is the stock locale
 * string id of the SP checkbox row; label is that string in Simplified Chinese. */
static const SpAfRow sp_af_rows[SP_AF_ROWS]={
    {0x001u,1u,1u,0u,0x2D7u,"单点AF"},
    {0x002u,2u,0u,0u,0x6F4u,"动态区域AF(S)"},
    {0x004u,2u,0u,1u,0x6F5u,"动态区域AF(M)"},
    {0x008u,2u,0u,2u,0x6F6u,"动态区域AF(L)"},
    {0x010u,3u,3u,0u,0x5A4u,"宽区域AF(S)"},
    {0x020u,4u,4u,0u,0x5A5u,"宽区域AF(L)"},
    {0x040u,12u,12u,0u,0x7ECu,"宽区域AF(C1)"},
    {0x080u,13u,13u,0u,0x7EDu,"宽区域AF(C2)"},
    {0x100u,5u,0u,0u,0x2D8u,"3D跟踪"},
    {0x200u,0u,11u,0u,0x1EEu,"对象跟踪AF"},
    {0x400u,6u,6u,0u,0x2D9u,"自动区域AF"}};
/* The two bindings this module declares: the TABLE read and the handler call
 * (sp-af-arena.json calling_convention). A declared name must not exist in the
 * core, so both live in the module's own namespace. */
static const FxBindingInfo sp_af_mask_binding={.name="sp_af.mask",.kind=FX_BIND_TABLE,.abi=FX_CALL_BYTES,.version=1u,
    .flags=FX_BIND_READ,.capabilities=FX_SDK_BINDING,.bytes=8u,.address=SP_AF_MASK_ADDRESS};
static const FxBindingInfo sp_af_write_binding={.name="sp_af.write",.kind=FX_BIND_FUNCTION,.abi=FX_CALL_AAPCS64,.version=1u,
    .flags=0u,.capabilities=FX_SDK_NATIVE,.bytes=0u,.address=SP_AF_HANDLER_ADDRESS};

static FxSdkClient client;
/* photo and video: the filtered words the camera held at the last read. pick_row and pick_value: the
 * accepted change waiting for its write. next_photo and next_video: the words of the write in flight,
 * the words of the read just before it with the picked row's bit changed; they become the model only
 * when the handler accepted the write, so a refused write leaves the model as the camera has it. */
static uint32_t stage,unavailable,row_index,photo,video,next_photo,next_video,pick_row,pick_value,status_pending;
/* revision[i]: the control revision of row i's last PUT, the stamp a change event must carry.
 * shown[i]: 0 not published, 1 off, 2 on; a row is republished only when its value changes. */
static uint32_t revision[SP_AF_ROWS],shown[SP_AF_ROWS];
static uint64_t mask_binding,write_binding; /* lease tokens of the two declared bindings */

static uint32_t photo_bit(uint32_t i) {return sp_af_rows[i].photo_mode?sp_af_rows[i].bit:0u;}
static uint32_t video_bit(uint32_t i) {return sp_af_rows[i].video_mode?sp_af_rows[i].bit:0u;}
static uint32_t is_on(uint32_t i) {return (photo&photo_bit(i)) || (video&video_bit(i))?1u:0u;}
static void copy_text(char *out,const char *in,uint32_t bytes){uint32_t i=0u;while(i+1u<bytes && in[i]){out[i]=in[i];++i;}out[i]=0;}
#define text(out,in) copy_text(out,in,(uint32_t)sizeof(out))
static uint32_t length(const char *s){uint32_t n=0u;while(s[n])++n;return n;}
static void hex4(char *out,uint32_t value) { /* four upper-case hex digits */
    for(uint32_t i=0u;i<4u;++i){uint32_t n=(value>>((3u-i)*4u))&0xFu;out[i]=(char)(n<10u?'0'+(int)n:'A'+(int)n-10);}
    out[4]=0;
}
/* "照片 05F0 / 视频 06F0": the filtered words, readable on the camera during a smoke test */
static void status_text(char *out) { /* out is FxUiControl.text: FX_UI_TEXT bytes */
    if(unavailable){copy_text(out,"功能未准备完成",(uint32_t)FX_UI_TEXT);return;}
    copy_text(out,"照片 ",(uint32_t)FX_UI_TEXT);
    uint32_t at=length("照片 ");
    hex4(out+at,photo);at+=4u;
    copy_text(out+at," / 视频 ",(uint32_t)FX_UI_TEXT-at);at+=length(" / 视频 ");
    hex4(out+at,video);
}
/* Republish every row (disabled when unavailable), then the status row. */
static void start_rows(void) {
    if(unavailable)for(uint32_t i=0u;i<SP_AF_ROWS;++i)shown[i]=0u;
    status_pending=1u;stage=ROW;row_index=0u;
}
static void rows_done(void) {stage=status_pending?STATUS:POLL;}
static int refused(FxResult result) {return result==FX_CAPABILITY || result==FX_STATE;}
/* One acknowledged reply advances the stage machine; any other result faults the module. */
static FxResult take(const FxServiceReply *r) {
    if(r->result==FX_BUSY)return FX_OK; /* deferred or busy: the same request goes out again */
    if(stage==CONFIGURE) {
        if(r->result!=FX_OK && r->result!=FX_STATE)return r->result;
        stage=DECLARE_MASK;
    } else if(stage==DECLARE_MASK || stage==DECLARE_WRITE) {
        if(refused(r->result)) {unavailable=1u;stage=PAGE;}
        else if(r->result==FX_OK)stage=stage==DECLARE_MASK?DECLARE_WRITE:OPEN_MASK;
        else return r->result;
    } else if(stage==OPEN_MASK || stage==OPEN_WRITE) {
        if(refused(r->result)) {unavailable=1u;stage=PAGE;}
        else if(r->result!=FX_OK)return r->result;
        else if(stage==OPEN_MASK) {
            if(!r->value[0] || r->value[1]!=FX_BIND_TABLE || r->value[2]!=FX_CALL_BYTES)return FX_INTEGRITY;
            mask_binding=r->value[0];stage=OPEN_WRITE;
        } else {
            if(!r->value[0] || r->value[1]!=FX_BIND_FUNCTION || r->value[2]!=FX_CALL_AAPCS64)return FX_INTEGRITY;
            write_binding=r->value[0];stage=PAGE;
        }
    } else if(stage==PAGE) {
        if(r->result!=FX_OK)return r->result;
        if(unavailable)start_rows();else stage=READ;
    } else if(stage==READ) {
        if(r->result!=FX_OK)return r->result;
        if(r->bytes!=8u)return FX_INTEGRITY;
        uint32_t raw[2];memcpy(raw,r->data,sizeof(raw));
        photo=raw[0]&SP_AF_PHOTO_BITS;video=raw[1]&SP_AF_VIDEO_BITS; /* the read-side filter, each domain on its own */
        status_pending=1u;stage=ROW;row_index=0u;
    } else if(stage==ROW) {
        if(r->result!=FX_OK)return r->result;
        revision[row_index]=(uint32_t)r->value[0];shown[row_index]=is_on(row_index)+1u;
        if(++row_index==SP_AF_ROWS)rows_done();
    } else if(stage==STATUS) {
        if(r->result!=FX_OK)return r->result;
        status_pending=0u;stage=POLL;
    } else if(stage==POLL) {
        if(r->result==FX_EMPTY)return FX_OK;
        if(r->result!=FX_OK)return r->result;
        if(r->bytes!=sizeof(FxUiEvent))return FX_INTEGRITY;
        FxUiEvent event;memcpy(&event,r->data,sizeof(event));
        if(unavailable || event.event!=FX_INPUT_CHANGE || event.control<SP_AF_ROW || event.control>=SP_AF_STATUS ||
            event.value>1u)return FX_OK;
        uint32_t i=event.control-SP_AF_ROW;
        if(event.reserved==revision[i] && event.value!=is_on(i)) {
            /* the row as last published was changed: read the words first (Ruling T7-2), then write */
            pick_row=i;pick_value=event.value;stage=REFRESH;
        } else {
            /* The core already applied the pick to the row (src/platform.c input): the shown
             * value was chosen again, or the pick came from a view older than the row's last
             * publication. Publish the row again so it shows the model and carries a fresh
             * revision; a stale pick is not written. */
            shown[i]=0u;row_index=i;stage=ROW;
        }
    } else if(stage==REFRESH) {
        /* The settings block's whole-record restore can rewrite both words between two reads. Take the
         * words as the camera holds them now as the model and change only the picked row's bit on them. */
        if(refused(r->result)) {unavailable=1u;start_rows();}
        else if(r->result!=FX_OK)return r->result;
        else if(r->bytes!=8u)return FX_INTEGRITY;
        else {
            uint32_t raw[2];memcpy(raw,r->data,sizeof(raw));
            photo=raw[0]&SP_AF_PHOTO_BITS;video=raw[1]&SP_AF_VIDEO_BITS;
            uint32_t p=photo_bit(pick_row),v=video_bit(pick_row);
            next_photo=photo;next_video=video;
            if(pick_value) {next_photo|=p;next_video|=v;}else {next_photo&=~p;next_video&=~v;} /* every covered domain in one write */
            stage=WRITE;
        }
    } else if(stage==WRITE) {
        if(refused(r->result)) {unavailable=1u;start_rows();} /* the model keeps the words the camera holds */
        else if(r->result!=FX_OK)return r->result;
        else if(r->bytes!=sizeof(FxNativeCallFrame))return FX_INTEGRITY;
        else {photo=next_photo;video=next_video;stage=READ;} /* read back through the TABLE binding before the rows are republished */
    } else return FX_STATE;
    return FX_OK;
}
static FxResult submit(const FxServiceModule *api) {
    while(stage==ROW && shown[row_index]==is_on(row_index)+1u) {if(++row_index==SP_AF_ROWS)rows_done();}
    if(stage==CONFIGURE)return fx_sdk_lifecycle(&client,api,FX_LIFE_CONFIGURE,FX_MODULE_EXTENSION);
    if(stage==DECLARE_MASK)return fx_sdk_declare(&client,api,&sp_af_mask_binding);
    if(stage==DECLARE_WRITE)return fx_sdk_declare(&client,api,&sp_af_write_binding);
    if(stage==OPEN_MASK)return fx_sdk_open(&client,api,sp_af_mask_binding.name,1u);
    if(stage==OPEN_WRITE)return fx_sdk_open(&client,api,sp_af_write_binding.name,1u);
    if(stage==READ || stage==REFRESH)return fx_sdk_platform(&client,api,FX_BIND_COPY,mask_binding,0u,8u,0,0u); /* offset 0, 8 bytes */
    if(stage==POLL)return fx_sdk_events(&client,api);
    if(stage==WRITE) {
        FxNativeCallFrame frame;memset(&frame,0,sizeof(frame));
        frame.abi=1u;frame.bytes=sizeof(frame);frame.integer[0]=next_photo;frame.integer[1]=next_video;
        return fx_sdk_call_frame(&client,api,write_binding,&frame);
    }
    FxUiControl c={.abi=1u,.bytes=sizeof(c),.id=stage==PAGE?SP_AF_PAGE:stage==ROW?SP_AF_ROW+row_index:SP_AF_STATUS,
        .parent=stage==PAGE?0u:SP_AF_PAGE,.flags=FX_UI_VISIBLE};
    if(stage==PAGE) {c.kind=FX_UI_PAGE;c.flags|=FX_UI_ENABLED;text(c.label,"单点AF拍摄对象侦测");}
    else if(stage==ROW) {
        c.kind=FX_UI_CHOICE;c.value=is_on(row_index);c.option_count=2u;
        if(!unavailable)c.flags|=FX_UI_ENABLED;
        text(c.label,sp_af_rows[row_index].label);text(c.options[0],"关闭");text(c.options[1],"开启");
    } else {c.kind=FX_UI_ACTION;text(c.label,"状态");status_text(c.text);}
    return fx_sdk_ui(&client,api,&c);
}
int fenestra_module_entry(const FxModuleServices *base) {
    if(!base || base->bytes!=sizeof(FxServiceModule))return 1;
    const FxServiceModule *api=(const FxServiceModule *)base;
    if(api->service_abi!=FX_SERVICE_ABI)return 2;
    if(client.pending) {
        FxServiceReply reply;FxResult taken=fx_sdk_take(&client,api,&reply);
        if(taken==FX_BUSY)return 0;
        if(taken!=FX_OK)return 3;
        FxResult handled=take(&reply);
        if(handled!=FX_OK)return 4;
    }
    FxResult result=submit(api);
    return result==FX_OK || result==FX_BUSY?0:5;
}
