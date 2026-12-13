# @TEST-SERIALIZE: postgres
# @TEST-EXEC: initdb postgres
# @TEST-EXEC: perl -pi.bak -E "s/#port =.*/port = 7772/;" postgres/postgresql.conf
# @TEST-EXEC: pg_ctl start -D postgres -l serverlog
# @TEST-EXEC: sleep 5
# @TEST-EXEC: createdb -p 7772 testdb
# @TEST-EXEC: psql -p 7772 testdb < dump.sql || true
# @TEST-EXEC: btest-bg-run zeek zeek %INPUT
# @TEST-EXEC: btest-bg-wait 10 || true
# @TEST-EXEC: pg_ctl stop -D postgres -m fast
# @TEST-EXEC: btest-diff out

# @TEST-START-FILE dump.sql
# CREATE TABLE port_proto (
# 	id integer NOT NULL,
# 	port_text text
# );

# COPY port_proto (id, port_text) FROM stdin;
# 1	2048/udp
# 2	443/tcp
# 3	1234
# \.
# @TEST-END-FILE

redef exit_only_after_terminate = T;

global outfile: file;

type PortRow: record {
	p: port;
};

event row(description: Input::EventDescription, tpe: Input::Event, r: PortRow)
	{
	print outfile, r$p;
	}

event zeek_init()
	{
	outfile = open("../out");
	Input::add_event([$source="select port_text as p from port_proto order by id;",
		$name="postgres_port_proto", $fields=PortRow, $ev=row, $want_record=T,
		$reader=Input::READER_POSTGRESQL, $config=table(["dbname"]="testdb", ["port"]="7772")]);
	}

event Input::end_of_data(name: string, source: string)
	{
	print outfile, "End of data";
	close(outfile);
	terminate();
	}
