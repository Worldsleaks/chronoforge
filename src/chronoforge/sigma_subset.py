"""Reviewed Sigma single-record subset. Unsupported constructs fail closed.

The official Sigma specification is https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html.
No heuristic translation of logsource or vendor field names.
"""
import re
from .hunting import valid_field, FIELDS, MAX_SPEC_BYTES

def load_rule(value):
    if isinstance(value,dict):return value
    if not isinstance(value,str) or not 1<=len(value.encode())<=MAX_SPEC_BYTES:raise ValueError("invalid bounded Sigma rule")
    try:import yaml
    except ImportError as exc:raise ValueError("YAML rules require the optional hunt extra; JSON rule objects are supported without it") from exc
    # Reject aliases, anchors, explicit tags and complex/oversized token streams
    # before constructing objects. Use a private loader (no global resolver edits).
    class Loader(yaml.SafeLoader):pass
    Loader.yaml_implicit_resolvers={k:[(tag,rx) for tag,rx in vals if tag!="tag:yaml.org,2002:timestamp"] for k,vals in yaml.SafeLoader.yaml_implicit_resolvers.items()}
    def mapping(loader,node):
        out={}
        for k,v in node.value:
            key=loader.construct_object(k,deep=True)
            if not isinstance(key,str) or key in out:raise ValueError("duplicate or non-text Sigma YAML key")
            out[key]=loader.construct_object(v,deep=True)
        return out
    Loader.add_constructor("tag:yaml.org,2002:map",mapping)
    try:
        for i,t in enumerate(yaml.scan(value,Loader=Loader)):
            if i>4096 or isinstance(t,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken,yaml.tokens.TagToken)):
                raise ValueError("YAML aliases, tags, anchors or excessive tokens are unsupported")
        return yaml.load(value,Loader=Loader)
    except (yaml.YAMLError,RecursionError) as exc:raise ValueError("invalid or overly nested Sigma YAML") from exc

def group(op,items):
    if not items:raise ValueError("empty Sigma group")
    return items[0] if len(items)==1 else {op:items}

def selection(value,field_map):
    if isinstance(value,list):
        if not value or len(value)>64 or not all(isinstance(v,dict) for v in value):raise ValueError("Sigma keyword lists are unsupported; use field mappings")
        return group("any",[selection(x,field_map) for x in value])
    if not isinstance(value,dict) or not 1<=len(value)<=64:raise ValueError("Sigma selection requires a nonempty field mapping")
    predicates=[]
    for field,values in value.items():
        if not isinstance(field,str):raise ValueError("invalid Sigma field")
        parts=field.split("|");name=parts[0];mods=parts[1:]
        if len(set(mods))!=len(mods) or set(mods)-{"contains","startswith","endswith","all","exists","cidr"}:raise ValueError("unsupported Sigma field modifier")
        variants=[x for x in mods if x!="all"]
        if len(variants)>1:raise ValueError("unsupported modifier combination")
        modifier=variants[0] if variants else None
        mapped=valid_field(field_map.get(name,name))
        if modifier=="exists" and ("all" in mods or type(values) is not bool):raise ValueError("Sigma exists requires a single boolean")
        vals=values if isinstance(values,list) else [values]
        if not 1<=len(vals)<=64:raise ValueError("invalid Sigma value list")
        tests=[]
        for v in vals:
            if type(v) not in {str,int,float,bool}:raise ValueError("Sigma null/complex values are not supported")
            op="eq";nocase=isinstance(v,str)
            if modifier=="exists":op="exists";nocase=False
            elif modifier=="cidr":
                if not isinstance(v,str):raise ValueError("Sigma CIDR requires string")
                op="cidr";nocase=False
            elif isinstance(v,str):
                # Sigma strings are case-insensitive wildcard patterns. Preserve
                # explicit escapes; modifier wraps patterns rather than regex.
                # A trailing escaped backslash must remain literal before a suffix star.
                if len(v)>510:raise ValueError("Sigma value too long")
                op="glob"
                if modifier in {"contains","endswith"}:v="*"+v
                if modifier in {"contains","startswith"}:
                    n=len(v)-len(v.rstrip("\\"))
                    # Preserve a terminal literal backslash before appending wildcard.
                    if n%2:v+="\\"
                    v+="*"
            elif modifier:raise ValueError("string modifier requires string")
            tests.append({"field":mapped,"op":op,"value":v,"nocase":nocase})
        predicates.append(group("all" if "all" in mods else "any",tests))
    return group("all",predicates)

def parse_condition(condition,selections):
    if not isinstance(condition,str) or not 1<=len(condition)<=2048:raise ValueError("single Sigma condition string required")
    # Tokenize allow-listed grammar only; aggregation/pipe/correlation not accepted.
    tokens=re.findall(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\*?|[()]",condition)
    if "".join(tokens)!="".join(condition.split()) or len(tokens)>128:raise ValueError("unsupported Sigma condition syntax")
    pos=0
    def take():
        nonlocal pos
        if pos>=len(tokens):raise ValueError("incomplete Sigma condition")
        v=tokens[pos];pos+=1;return v
    def peek():return tokens[pos] if pos<len(tokens) else None
    def factor(depth):
        if depth>16:raise ValueError("Sigma condition nesting exceeds policy")
        t=take()
        if t=="not":return {"not":factor(depth+1)}
        if t=="(":
            v=expression(depth+1)
            if take()!=")":raise ValueError("unbalanced Sigma condition")
            return v
        if t in {"1","all"} and peek()=="of":
            take();pattern=take()
            if pattern=="them":names=sorted(selections)
            elif pattern.endswith("*"):names=sorted(k for k in selections if k.startswith(pattern[:-1]))
            else:raise ValueError("only 1/all of them or prefix* is supported")
            return group("any" if t=="1" else "all",[selections[k] for k in names])
        if t not in selections:raise ValueError("unknown or unsupported Sigma selection")
        return selections[t]
    def conjunction(depth):
        values=[factor(depth)]
        while peek()=="and":take();values.append(factor(depth))
        return group("all",values)
    def expression(depth):
        values=[conjunction(depth)]
        while peek()=="or":take();values.append(conjunction(depth))
        return group("any",values)
    result=expression(0)
    if pos!=len(tokens):raise ValueError("unsupported Sigma condition")
    return result

def compile_sigma(spec,scope):
    if spec.get("logsource_confirmed") is not True or not any(k in scope for k in {"source","adapter","product","provider","log_type"}):
        raise ValueError("Sigma requires analyst-confirmed logsource and explicit source scope")
    rule=load_rule(spec.get("rule"))
    if not isinstance(rule,dict) or not isinstance(rule.get("title"),str) or not 1<=len(rule["title"])<=256:raise ValueError("Sigma title required")
    if set(rule)&{"correlation","aggregation","action"}:raise ValueError("Sigma correlation or executable actions are unsupported")
    logsource=rule.get("logsource")
    if not isinstance(logsource,dict) or not any(isinstance(logsource.get(k),str) and logsource[k] for k in ("category","product","service")):
        raise ValueError("Sigma logsource required")
    if len(logsource)>16 or any(not isinstance(k,str) or not isinstance(v,str) or len(v)>1024 for k,v in logsource.items()):
        raise ValueError("invalid Sigma logsource")
    mapping=spec.get("field_map",{})
    if not isinstance(mapping,dict) or len(mapping)>64:raise ValueError("invalid Sigma field map")
    for k,v in mapping.items():
        if not isinstance(k,str) or not 1<=len(k)<=256:raise ValueError("invalid mapped Sigma field")
        valid_field(v)
    detection=rule.get("detection")
    if not isinstance(detection,dict) or not 2<=len(detection)<=33 or "timeframe" in detection:raise ValueError("invalid or unsupported Sigma detection")
    selections={}
    for name,value in detection.items():
        if name=="condition":continue
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}",name) or name in {"and","or","not","of","all","them"}:
            raise ValueError("unsupported Sigma selection name")
        selections[name]=selection(value,mapping)
    result=parse_condition(detection.get("condition"),selections)
    return result,{"title":rule["title"],"id":rule.get("id") if isinstance(rule.get("id"),str) else None,
                   "logsource":logsource,"field_map":mapping,"logsource_confirmed_by_operator":True,
                   "compatibility":"single-record bounded subset; missing values use conservative three-valued logic"}
