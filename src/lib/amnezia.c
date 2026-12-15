/* Клиентский экспорт AmneziaVPN и нативный wg-quick. Здесь нет входа
 * в API сервиса, администрирования сервера или исполнения команд из
 * профиля. У ошибки только наш текст, в том числе при битом JSON.
 * Оболочка по ExportController::generateConnectionConfig. Внутренние
 * поля — ContainerConfig и Awg/WireGuard/XrayProtocolConfig. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include "amnezia.h"
#include "awgparams.h"
#include "ynode.h"
#include "jsonw.h"
#include "puff.h"
#include "wipe.h"

typedef const struct ynode Node;
static Node *get(Node *n, const char *key) { return ynode_get(n,key); }
static const char *value(Node *n) {
    return n && n->kind==YN_SCALAR && !ynode_is_null(n)?n->str:"";
}
static const char *field(Node *n,const char *k) { return value(get(n,k)); }
static const char *first(const char *a,const char *b) { return *a?a:b; }
static void discard(void *p,size_t n) {
    if (p) { steer_wipe(p,n); free(p); }
}
void amnezia_free(struct amnezia_result *r) {
    for (size_t i=0;i<r->count;i++) discard(r->output[i].text,r->output[i].len);
    memset(r,0,sizeof *r);
}
static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static int decode(const char *s,size_t n,uint8_t *p,size_t *len) {
    unsigned bits=0, x=0;
    *len=0;
    size_t orig=n;
    while (n && s[n-1]=='=') n--;
    if (orig-n>2 || (orig!=n && orig%4) || n%4==1) return -1;
    for (size_t i=0;i<n;i++) {
        const char *v=strchr(alphabet,s[i]);
        if (!v || !s[i]) return -1;
        x=(x<<6)|(unsigned)(v-alphabet); bits+=6;
        if (bits>=8) { bits-=8; p[(*len)++]=x>>bits; }
    }
    return x&((1u<<bits)-1)?-1:0;
}
static struct ydoc *document(const char *text,size_t n) {
    while (n && *text && strchr(" \r\n\t",*text)) { text++; n--; }
    if (!n || *text!='{' || memchr(text,0,n)) return NULL;
    struct ydoc *d=ydoc_parse_secret(text,n);
    if (d && ydoc_root(d)->kind!=YN_MAP) { ydoc_free(d); return NULL; }
    return d;
}
static struct ydoc *unpack(const char *s,size_t n) {
    uint8_t *b=malloc(n);
    struct puff_stream *p=NULL;
    struct ydoc *d=NULL;
    size_t size=0, len=0;
    unsigned char *text=NULL;
    if (!b || decode(s,n,b,&size) || size<12) goto done;
    len=be32(b);
    if (!len || len>AMNEZIA_INPUT_MAX || (b[4]&15)!=8 || b[4]>>4>7 ||
        (b[5]&32) || (b[4]*256+b[5])%31) goto done;
    text=malloc(len+1); p=malloc(sizeof *p);
    if (!text || !p) goto done;
    puff_stream_init(p,b+6,size-10);
    if (puff_stream_read(p,text,len+1)!=(long)len || !puff_stream_done(p) ||
        p->incnt!=size-10 || puff_stream_adler(p)!=be32(b+size-4)) goto done;
    d=document((char *)text,len);
done:
    discard(text,len+1); discard(p,sizeof *p); discard(b,n);
    return d;
}
static int add(struct amnezia_result *r,const char *protocol,char *text,size_t n) {
    if (r->count>=AMNEZIA_MAX_OUTPUTS || !text || !n || n>AMNEZIA_INPUT_MAX) {
        discard(text,n); return -1;
    }
    struct amnezia_output *o=&r->output[r->count++];
    o->kind=protocol?"tunnel":"awg"; o->protocol=protocol;
    o->text=text; o->len=n;
    return 0;
}
/* Переносим только строки настройки. Шелл-команды и комментарии
 * не должны ожить, если сохранённый .conf позже откроют wg-quick.
 * Шаблон Amnezia оставляет MTU в соседнем поле last_config. */
static int wg(struct amnezia_result *r,const char *text,size_t n,const char *mtu) {
    struct awg_conf *c=calloc(1,sizeof *c);
    struct awg_secrets sec;
    char err[192];
    if (!c || n>256*1024) { free(c); return -1; }
    int bad=awg_conf_parse(text,n,c,&sec,err,sizeof err);
    int insert=!c->mtu && *mtu;
    if (insert && (strlen(mtu)>5 || mtu[strspn(mtu,"0123456789")] || atoi(mtu)<1280 || atoi(mtu)>65535))
        bad=1;
    if (!bad && insert) c->mtu=atoi(mtu);
    if (!bad) bad=aw_validate(c,&sec,err,sizeof err);
    awg_secrets_wipe(&sec); awg_conf_free(c); free(c);
    steer_wipe(err,sizeof err);
    if (bad) return -1;
    char *buf=malloc(n+32);
    if (!buf) return -1;
    size_t len=0;
    for (size_t pos=0;pos<n;) {
        const char *line=text+pos, *e=memchr(line,'\n',n-pos);
        if (!e) e=text+n;
        pos=(size_t)(e-text)+1;
        const char *hash=memchr(line,'#',e-line);
        if (hash) e=hash;
        while (e>line && strchr(" \t\r",e[-1])) e--;
        while (line<e && strchr(" \t\r",*line)) line++;
        if (line==e) continue;
        size_t k=0;
        while (line+k<e && !strchr(" \t\r=",line[k])) k++;
        static const char *const skip[]={"PreUp","PostUp","PreDown","PostDown","SaveConfig","Table","FwMark",NULL};
        int drop=0;
        for (size_t i=0;skip[i];i++) if (k==strlen(skip[i]) && !strncasecmp(line,skip[i],k)) drop=1;
        if (drop) continue;
        memcpy(buf+len,line,e-line); len+=e-line;
        buf[len++]='\n';
        if (insert && e-line==11 && !strncasecmp(line,"[Interface]",11))
            len+=snprintf(buf+len,n+32-len,"MTU = %s\n",mtu);
    }
    buf[len]=0;
    if (len>256*1024) { discard(buf,len); return -1; }
    return add(r,NULL,buf,len);
}
static int single(const char *s) { return !strpbrk(s,"\r\n#"); }
static int port_ok(const char *p) {
    return *p && strlen(p)<=5 && !p[strspn(p,"0123456789")] && atoi(p)>0 && atoi(p)<=65535;
}
static int host_ok(const char *h) {
    struct in6_addr a;
    return *h && strlen(h)<254 && (strchr(h,':')?inet_pton(AF_INET6,h,&a)==1:
        !h[strspn(h,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")]);
}
static int param(FILE *f,const char *k,const char *v) {
    if (!single(v)) return -1;
    if (*v) fprintf(f,"%s = %s\n",k,v);
    return 0;
}
/* Если нативного текста нет, берём только поля клиента. Ключи сервера
 * и учётная запись SSH никогда не становятся ключами туннеля. */
static int wg_fields(struct amnezia_result *r,Node *root,Node *proto,Node *client) {
    const char *host=first(field(client,"cascadeEndpoint"),first(field(client,"hostName"),field(root,"hostName")));
    const char *port=first(field(client,"cascadePort"),first(field(client,"port"),field(proto,"port")));
    if (!host_ok(host) || !port_ok(port) || !*field(client,"client_ip")) return -1;
    char *buf=NULL;
    size_t n=0;
    FILE *f=open_memstream(&buf,&n);
    if (!f) return -1;
    fputs("[Interface]\n",f);
    int bad=param(f,"Address",field(client,"client_ip")) || param(f,"PrivateKey",field(client,"client_priv_key")) ||
            param(f,"MTU",field(client,"mtu"));
    static const char *const keys[]={"Jc","Jmin","Jmax","S1","S2","S3","S4","H1","H2","H3","H4",
        "I1","I2","I3","I4","I5","HeaderProtectionKey","ContentPaddingAddition","RekeyAfterTime",
        "RekeyTimeout","RejectAfterTime","KeepaliveTimeout","MaxHandshakeAttempts","RandomTrailers","DisableCookies"};
    for (size_t i=0;i<sizeof keys/sizeof *keys;i++)
        bad|=param(f,keys[i],first(field(client,keys[i]),field(proto,keys[i])));
    fputs("[Peer]\n",f);
    bad|=param(f,"PublicKey",field(client,"server_pub_key"));
    bad|=param(f,"PresharedKey",field(client,"psk_key"));
    bad|=param(f,"PersistentKeepalive",field(client,"persistent_keep_alive"));
    fprintf(f,strchr(host,':')?"Endpoint = [%s]:%s\n":"Endpoint = %s:%s\n",host,port);
    Node *a=get(client,"allowed_ips");
    if (!a) fputs("AllowedIPs = 0.0.0.0/0, ::/0\n",f);
    else if (a->kind==YN_SEQ) {
        for (size_t i=0;i<a->len;i++) bad|=param(f,"AllowedIPs",value(ynode_at(a,i)));
    } else bad|=param(f,"AllowedIPs",value(a));
    bad|=ferror(f);
    bad|=fclose(f);
    int rc=bad?-1:wg(r,buf,n,"");
    discard(buf,n);
    return rc;
}

/* Сохраняем один outbound Xray в формате, который читает vless_parse_sub.
 * Не теряем настройки Reality, TLS, XHTTP или gRPC при переводе в URL.
 * Inbounds, DNS и правила из приложения в Steer не переносим. */
static void json(FILE *f,Node *n) {
    if (n->kind==YN_SCALAR) {
        if (n->style==YS_PLAIN && (!strcmp(n->str,"true") || !strcmp(n->str,"false") ||
            !strcmp(n->str,"null") || (*n->str && !n->str[strspn(n->str,"0123456789.eE+-")])))
            fputs(n->str,f);
        else jsonw_str(f,n->str);
        return;
    }
    int map=n->kind==YN_MAP;
    fputc(map?'{':'[',f);
    for (size_t i=0;i<n->len;i++) {
        if (i) fputc(',',f);
        if (map) { jsonw_str(f,ynode_key_at(n,i)->str); fputc(':',f); }
        json(f,map?ynode_val_at(n,i):ynode_at(n,i));
    }
    fputc(map?'}':']',f);
}
static int vless(struct amnezia_result *r,Node *ob) {
    Node *settings=get(ob,"settings"), *server=ynode_at(get(settings,"vnext"),0);
    Node *user=server?ynode_at(get(server,"users"),0):settings;
    if (!server) server=settings;
    if (!host_ok(field(server,"address")) || !port_ok(field(server,"port")) || !*field(user,"id")) return -1;
    Node *stream=get(ob,"streamSettings");
    if (!strcmp(field(stream,"security"),"reality")) {
        Node *reality=get(stream,"realitySettings");
        if (!*field(reality,"publicKey") && !*field(reality,"password")) return -1;
    }
    char *buf=NULL;
    size_t n=0;
    FILE *f=open_memstream(&buf,&n);
    if (!f) return -1;
    fputs("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":",f);
    json(f,settings);
    if (stream) { fputs(",\"streamSettings\":",f); json(f,stream); }
    fputs("}]}\n",f);
    int bad=ferror(f);
    if (fclose(f) || bad) { discard(buf,n); return -1; }
    return add(r,"vless",buf,n);
}
static int ss(struct amnezia_result *r,Node *server) {
    const char *host=first(field(server,"address"),field(server,"server"));
    const char *port=first(field(server,"port"),field(server,"server_port"));
    const char *method=field(server,"method"), *pass=field(server,"password");
    static const char *const methods[]={"aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","chacha20-poly1305",
        "2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305","none","plain",NULL};
    size_t i=0;
    while (methods[i] && strcasecmp(method,methods[i])) i++;
    if (!methods[i] || !host_ok(host) || !port_ok(port) || !*pass || strlen(pass)>=256 ||
        *field(server,"plugin")) return -1;
    char ui[320];
    int n=snprintf(ui,sizeof ui,"%s:%s",method,pass);
    char *url=malloc(800);
    if (!url) { steer_wipe(ui,sizeof ui); return -1; }
    strcpy(url,"ss://");
    size_t len=5;
    unsigned x=0,bits=0;
    for (int j=0;j<n;j++) {
        x=(x<<8)|(uint8_t)ui[j]; bits+=8;
        while (bits>=6) { bits-=6; url[len++]=alphabet[(x>>bits)&63]; }
    }
    if (bits) url[len++]=alphabet[(x<<(6-bits))&63];
    steer_wipe(ui,sizeof ui);
    len+=snprintf(url+len,800-len,strchr(host,':')?"@[%s]:%s\n":"@%s:%s\n",host,port);
    return add(r,"shadowsocks",url,len);
}
static int xray(struct amnezia_result *r,Node *client,int standalone_ss,char *err,size_t cap) {
    Node *a=get(client,"outbounds");
    if (!a && standalone_ss) return ss(r,client);
    if (!a || a->kind!=YN_SEQ) return -1;
    size_t before=r->count;
    for (size_t i=0;i<a->len;i++) {
        Node *ob=ynode_at(a,i);
        const char *proto=field(ob,"protocol");
        if (!strcmp(proto,"vless")) {
            if (vless(r,ob)) return -1;
        } else if (!strcmp(proto,"shadowsocks")) {
            Node *servers=get(get(ob,"settings"),"servers");
            if (!servers || servers->kind!=YN_SEQ || !servers->len) return -1;
            for (size_t j=0;j<servers->len;j++) if (ss(r,ynode_at(servers,j))) return -1;
        } else if (strcmp(proto,"freedom") && strcmp(proto,"blackhole") && strcmp(proto,"dns")) {
            static const char *const names[]={"Trojan","VMess","SOCKS","HTTP","Hysteria","WireGuard","OpenVPN","Cloak","IKEv2",NULL};
            for (size_t j=0;names[j];j++) if (!strcasecmp(proto,names[j]))
                snprintf(err,cap,"протокол %s в Xray не поддерживается",names[j]);
            return -1;
        }
    }
    return before==r->count?-1:0;
}
static const char *unsupported(const char *id) {
    /* Только известные имена. Неизвестная строка может содержать секрет. */
    if (strcasestr(id,"cloak")) return "Cloak";
    if (strcasestr(id,"openvpn")) return "OpenVPN";
    if (strcasestr(id,"ikev2") || strcasestr(id,"ipsec")) return "IKEv2";
    if (strcasestr(id,"socks5")) return "SOCKS5";
    if (strcasestr(id,"mtproxy")) return "MTProxy";
    if (strcasestr(id,"sftp")) return "SFTP";
    if (strcasestr(id,"telemt")) return "Telemt";
    if (strcasestr(id,"tproxy")) return "TProxy";
    if (strcasestr(id,"tor")) return "Tor";
    if (strcasestr(id,"dns")) return "DNS";
    return "неизвестный контейнер";
}
static int container(struct amnezia_result *r,Node *root,Node *item,char *err,size_t cap) {
    const char *id=field(item,"container");
    if (!strncmp(id,"amnezia-",8)) id+=8;
    int wire=!strcmp(id,"wireguard"), awg=!strcmp(id,"awg") || !strcmp(id,"awg2");
    int shadow=!strcmp(id,"ssxray") || !strcmp(id,"shadowsocks") || !strcmp(id,"ss");
    if (!awg && !wire && !shadow && strcmp(id,"xray")) {
        snprintf(err,cap,"протокол %s не поддерживается",unsupported(id));
        return -1;
    }
    Node *proto=get(item,awg?"awg":id);
    if (!proto) proto=get(item,id);
    if (!proto && shadow) proto=get(item,"shadowsocks");
    if (!proto && shadow) proto=get(item,"xray");
    Node *client=get(proto,"last_config");
    if (!client && (get(proto,"config") || get(proto,"outbounds") || get(proto,"client_priv_key") ||
                   (shadow && get(proto,"method")))) client=proto;
    if (!client) {
        snprintf(err,cap,"нет клиентского профиля, экспортируйте конфигурацию подключения в Amnezia");
        return -1;
    }
    struct ydoc *last=NULL, *inner=NULL;
    int rc=-1;
    if (client->kind==YN_SCALAR) {
        const char *s=value(client);
        if ((awg || wire) && *s=='[') return wg(r,s,strlen(s),"");
        last=document(s,strlen(s));
        client=ydoc_root(last);
    }
    if (!client || client->kind!=YN_MAP) goto done;
    Node *config=get(client,"config");
    if (awg || wire) {
        const char *s=value(config);
        if (*s) rc=wg(r,s,strlen(s),field(client,"mtu"));
        else rc=wg_fields(r,root,proto,client);
    } else {
        if (config && config->kind==YN_SCALAR) {
            inner=document(value(config),strlen(value(config)));
            client=ydoc_root(inner);
        } else if (config) client=config;
        rc=xray(r,client,shadow,err,cap);
        if (rc && !*err) snprintf(err,cap,"неподдерживаемый или неполный профиль %s",shadow?"Shadowsocks":"Xray (нужен VLESS или Shadowsocks)");
    }
done:
    ydoc_free(inner); ydoc_free(last);
    return rc;
}
int amnezia_import(const char *s,size_t n,struct amnezia_result *r,char *err,size_t cap) {
    if (!r || !err || !cap) return -1;
    memset(r,0,sizeof *r); *err=0;
    if (!s || !n || n>AMNEZIA_INPUT_MAX || memchr(s,0,n)) {
        snprintf(err,cap,"неверный размер или нулевой байт"); return -1;
    }
    if (n>=3 && !memcmp(s,"\xef\xbb\xbf",3)) { s+=3; n-=3; }
    while (n && strchr(" \t\r\n",*s)) { s++; n--; }
    int bad=0;
    if (n>=6 && !memcmp(s,"vpn://",6)) {
        while (n && strchr(" \t\r\n",s[n-1])) n--;
        struct ydoc *d=unpack(s+6,n-6);
        Node *root=ydoc_root(d), *a=get(root,"containers");
        if (!root) { snprintf(err,cap,"повреждена ссылка AmneziaVPN"); bad=1; }
        else if (!a || a->kind!=YN_SEQ || !a->len) {
            if (get(root,"api_config") || get(get(root,"auth_data"),"api_key"))
                snprintf(err,cap,"это ключ подписки Amnezia; экспортируйте в приложении Amnezia конфиг AmneziaWG и импортируйте его");
            else snprintf(err,cap,"нет контейнеров Amnezia с конфигурацией подключения");
            bad=1;
        } else if (a->len>AMNEZIA_MAX_OUTPUTS) bad=1;
        else for (size_t i=0;i<a->len && !bad;i++) bad=container(r,root,ynode_at(a,i),err,cap);
        ydoc_free(d);
    } else bad=wg(r,s,n,"");
    if (bad || !r->count) {
        amnezia_free(r);
        if (!*err) snprintf(err,cap,"неверная конфигурация подключения AmneziaWG/WireGuard или контейнер Amnezia");
        return -1;
    }
    return 0;
}
